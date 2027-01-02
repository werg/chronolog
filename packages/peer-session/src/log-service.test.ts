import { handIn, said, written, badlySigned } from './entries.fixture.js'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { computeCasHash, ContentAddressedStore, DEFAULT_CAS_MAX_CHUNK_BYTES, encodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { decodeEntry, encodeEntry, type DomainProgram } from '@chronolog/kernel'
import { KEY_SCHEME, bytesToHex, perfCounters, resetPerfCounters, type PrincipalId, utf8 } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { signLogSignalFrame } from './log-signal-frame.js'
import { notaryPolicy } from './log-anchors.js'
import { createAuthorityEntry } from './authority-fold.js'
import { admitAs, grant, openTo } from './authority-page.fixture.js'
import { ACCOUNTS, ANYONE, PAGE } from '@chronolog/authority'
import { decodeRecord, encodeRecord, LogStoreKeys } from './log-session-storage.js'
import { contentInStore } from './content-host.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, createPseudonym, generateEpochKey, groupEpoch, sealGroupLockbox, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { DatabaseSync } from 'node:sqlite'
import {
  LOG_STORAGE_SCHEMA_SQL,
  createSqlLogStorage,
  connectLogService,
  createLogServiceHandler,
  encodeCompactContentQuery,
  decodeLogValue,
  decodeLogWire,
  encodeLogValue,
  encodeLogWire,
  LOG_WIRE_TYPE,
  openLogServiceHost,
  signHostRequest,
  type LogServiceHost,
} from './log-service.js'
import { rootSaidBy, signedVote } from './votes.fixture.js'
import { votesDomain } from './entry-log.js'
import { publicNames, type PublicName } from './public-name.js'

const notes: DomainProgram = {
  hash: 'd'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

/**
 * A service over HTTP and its signal sockets, as a deployed host serves them: `requests` lists every
 * request path, `sockets` every socket opened; `drop()` closes the open ones from the service's side,
 * `refuse` closes new ones before they answer, and `hold` delays answering the signed request.
 */
function signalService(host: LogServiceHost) {
  const handler = createLogServiceHandler(host)
  const requests: string[] = []
  const fetch = async (input: string, init: RequestInit): Promise<Response> => {
    requests.push(new URL(input).pathname)
    return (await handler(new Request(input, init)))!
  }
  const state = { refuse: false, hold: Promise.resolve(), dropRelays: false }
  const sockets: ServedSocket[] = []
  class ServedSocket extends EventTarget {
    readyState = 0
    readonly sent: unknown[] = []
    readonly #watch = new AbortController()
    constructor(readonly url: string, readonly protocol: string) {
      super()
      sockets.push(this)
      queueMicrotask(() => {
        if (state.refuse) { this.close(); return }
        this.readyState = 1
        this.dispatchEvent(new Event('open'))
      })
    }
    reply(body: unknown) {
      if (this.readyState !== 1) return
      const event = new Event('message') as Event & { data?: string }
      event.data = encodeLogWire(body)
      this.dispatchEvent(event)
    }
    send(text: string) {
      const message = decodeLogWire(text) as { relay?: number; args?: [string, Uint8Array, string | null] }
      this.sent.push(message)
      if (message.relay === undefined) {
        void state.hold.then(() => host.watchSignals(message as Parameters<LogServiceHost['watchSignals']>[0], batch => this.reply(batch), this.#watch.signal))
          .catch(err => { this.reply({ error: String(err.message) }); this.close() })
        return
      }
      if (state.dropRelays) { this.close(); return }
      void host.relaySignalFrame(...message.args!).then(result => this.reply({ relayed: message.relay, result }), err => this.reply({ relayed: message.relay, error: String(err.message) }))
    }
    close() {
      if (this.readyState > 1) return
      this.readyState = 3
      this.#watch.abort()
      queueMicrotask(() => this.dispatchEvent(new Event('close')))
    }
  }
  const drop = () => { for (const socket of sockets) socket.close() }
  return { fetch, requests, sockets, state, drop, Socket: ServedSocket as unknown as typeof WebSocket }
}

/** The address `url` as this build asks it. */
const spoken = (url: string) => `${url}${url.includes('?') ? '&' : '?'}protocol=${CHRONOLOG_PROTOCOL}`

/** Where these services are reached: what their requests are made out to. */
const HERE = 'http://service.test'

/** A request to open the log as `signer`. */
const bootAs = (signer: ReturnType<typeof createLogIdentity>, logId: string, issuedAtMs: number) => signHostRequest({ to: HERE, action: 'read', logId, body: null, issuedAtMs, signer })

function overHttp(host: LogServiceHost, methods?: Parameters<typeof createLogServiceHandler>[1]) {
  const handler = createLogServiceHandler(host, methods)
  const fetch = async (input: string, init: RequestInit): Promise<Response> => (await handler(new Request(input, init)))!
  return { handler, client: connectLogService('http://service.test/log', { fetch }) }
}

describe('hosted log service', () => {
  it('folds an authority submit with its missing predecessors in one service request', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const transport = signalService(host)
    const client = connectLogService('http://service.test/log', { fetch: transport.fetch })
    const owner = createLogIdentity()
    const genesis = await createLog(client, { creator: owner })
    const session = new LogSession({ logId: genesis.logId, identity: owner, host: client, genesis })
    await session.bootFromHost()
    const first = createLogIdentity().id
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: first, role: 'writer' })
    const second = createLogIdentity().id
    transport.requests.length = 0
    expect(await session.submitAuthority(admitAs(second, 'reader'))).toMatchObject({ ok: true })
    expect(transport.requests).toEqual(['/log/submitEntries'])
    const whoMay = session.authority!.whoMay(Number.MAX_SAFE_INTEGER)
    expect([whoMay.can(first, 'write', PAGE), whoMay.can(second, 'read', PAGE), whoMay.can(second, 'write', PAGE)]).toEqual([true, true, false])
    await session.close()
  })

  it('stores a value with its bytes as they are behind the JSON, and gives each reader bytes of its own', () => {
    const long = new Uint8Array(3_309).map((_, i) => i * 7)
    const value = { 2: new Uint8Array([2]), 1: new Uint8Array(0), long, again: long, m: new Map([[new Uint8Array([9]), 1n]]), tag: { $b: [0, 5] }, u: [undefined, null] }
    const stored = encodeRecord(value)
    expect(stored.length).toBeLessThan(2 * long.length + 250)
    // A store may answer with a part of a larger buffer
    const shifted = new Uint8Array(stored.length + 5)
    shifted.set(stored, 3)
    const at = shifted.subarray(3, 3 + stored.length), back = decodeRecord<typeof value>(at)
    expect(back).toEqual(value)
    back.long.fill(0)
    expect(decodeRecord(at)).toEqual(value)
    for (const cut of [0, 3, 20, stored.length - 1]) expect(() => decodeRecord(stored.subarray(0, cut))).toThrow()
  })

  it('checks an authority fact\'s signature once, when it arrives, not again on each later fold', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    const early = Date.now()
    await new Promise(resolve => setTimeout(resolve, 5))
    for (let i = 0; i < 6; i++) await admitPrincipal(host, logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    const checks = () => { const c = perfCounters(); return (c['mldsa65.verify:chronolog/entries/v2'] ?? 0) + (c['mldsa65.memo:chronolog/entries/v2'] ?? 0) }
    const authorityFacts = async () => Object.values((await host.boot({ logId })).deltaEntries).flat().filter(e => said(e.entry) !== undefined).length
    const held = await authorityFacts()
    clearMLDSA65Memo()
    const before = checks()
    const late = createLogIdentity().publicKeyHex
    await admitPrincipal(host, logId, { admitter: owner, principalHex: late, role: 'writer' })
    // The new admission is checked once; the seven facts already held are folded on their stored word
    expect(checks() - before).toBe(1)
    expect(await authorityFacts()).toBe(held + 1)
    // A fact dated inside the history folds the held ones again, still on their stored word
    const inside = createAuthorityEntry({ logId, author: owner, authorTimeMs: early + 1, assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
    const insideBefore = checks()
    expect(await handIn(host, logId, { domain: 'authority', ...inside })).toMatchObject({ ok: true })
    expect(checks() - insideBefore).toBe(1)
    expect(await authorityFacts()).toBe(held + 2)
    // A forged admission is still checked, and refused
    const genuine = createAuthorityEntry({ logId, author: owner, authorTimeMs: Date.now(), assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
    const sent = checks()
    expect(await handIn(host, logId, { domain: 'authority', ...badlySigned(genuine) })).toMatchObject({ ok: false, code: 'INVALID_SIGNATURE' })
    expect(checks() - sent).toBe(1)
    expect(await authorityFacts()).toBe(held + 2)
  })

  it('folds a stored authority fact only under the id it is stored at: a corrupted record admits no one', async () => {
    const store = new MemoryBytesStore(), identity = createLogIdentity()
    const first = openLogServiceHost({ origins: [HERE], identity, store })
    const owner = createLogIdentity(), corrupted = createLogIdentity(), intact = createLogIdentity()
    const { logId } = await createLog(first, { creator: owner })
    await admitPrincipal(first, logId, { admitter: owner, principalHex: corrupted.id, role: 'writer' })
    // The admission's record is altered in storage (one byte of its seed): it no longer hashes to its id
    const prefix = `${LogStoreKeys.domain(logId, 'authority')}/e/`
    const records: { key: string, value: Uint8Array }[] = []
    for await (const e of store.iteratePrefix(prefix)) records.push(e)
    const last = records.sort((a, b) => a.key < b.key ? -1 : 1).at(-1)!
    const row = decodeRecord<{ entry: Uint8Array }>(last.value), open = decodeEntry(row.entry)
    await store.put(last.key, encodeRecord({ ...row, entry: encodeEntry({ ...open, seed: open.seed.map(b => b ^ 1) }) }))
    // A service opened over the store folds the stored facts (a running one extends the fold it
    // holds for a fact at the tip, so it reads none of them back)
    const host = openLogServiceHost({ origins: [HERE], identity, store })
    await admitPrincipal(host, logId, { admitter: owner, principalHex: intact.id, role: 'writer' })
    const write = (author: LogPrincipalIdentity) => host.submitEntries(logId, { domain: '/', items: [written(author, { logId, domain: '/', at: Date.now(), commands: [{ topic: 'feed', command: 'add', input: {} }] })] })
    expect((await write(intact))[0]).toMatchObject({ ok: true })
    expect((await write(corrupted))[0]).toMatchObject({ ok: false })
  })

  it('serves public pages by GET and keeps signed pulls on POST', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    const handler = createLogServiceHandler(host)
    const base = 'http://service.test/log'
    const requests: Request[] = []
    const client = connectLogService(base, { fetch: async (url, init) => {
      const request = new Request(url, init)
      requests.push(request)
      return (await handler(request))!
    } })
    const get = async (args: unknown[]) => (await handler(new Request(spoken(`${base}/pullAfter?a=${encodeURIComponent(encodeLogWire(args))}`))))!
    expect((await get([logId,'authority',''])).headers.get('cache-control')).toBe('no-store')
    expect((await get([logId,'authority','',{reader:{}}])).status).toBe(400)
    const reader = signHostRequest({ to: HERE, action: 'read', logId, signer: owner, issuedAtMs: Date.now(), body: null })
    expect((await client.pullAfter(logId,'authority','')).entries).toEqual([])
    expect((await client.pullAfter(logId,'authority','',{reader})).entries).toEqual([])
    expect(requests.map(r => r.method)).toEqual(['GET', 'POST'])
    expect(requests.map(r => r.cache)).toEqual(['no-store', 'no-store'])
  })

  it('serves immutable compact content GETs without caching absent, empty or malformed answers', async () => {
    const hash = computeCasHash(new Uint8Array([42]))
    const node = { hash, encoded: encodeCasNode(new Uint8Array([42])), partition: 'public' }
    const call = vi.fn(async (_method: string, args: readonly unknown[]) => {
      const hashes = args[1] as string[]
      return { nodes: hashes.includes(hash) ? [node] : [], absent: hashes.filter(h => h !== hash) }
    })
    const handler = createLogServiceHandler({ call })
    const getQuery = async (query: string) => (await handler(new Request(`https://host/log/getContent?protocol=${CHRONOLOG_PROTOCOL}&${query}`)))!
    const options = { encodings: ['deflate-raw'] }
    const ok = await getQuery(encodeCompactContentQuery('log', [hash], options))
    expect(call).toHaveBeenCalledWith('getContent', ['log', [hash], options])
    expect(ok.headers.get('cache-control')).toBe('public, max-age=31536000, immutable')
    expect(decodeLogValue(new Uint8Array(await ok.arrayBuffer()))).toEqual({ result: { nodes: [node], absent: [] } })
    for (const hashes of [[hash, 'f'.repeat(64)], []]) {
      const response = await getQuery(encodeCompactContentQuery('log', hashes))
      expect(response.status).toBe(200)
      expect(response.headers.get('cache-control')).toBe('no-store')
    }
    call.mockClear()
    for (const bad of ['', 'e=deflate-raw', 'l=&h=abc', 'l=log&a=1', 'l=log&c=2', 'l=log&unknown=1']) {
      const refused = await getQuery(bad)
      expect(refused.status).toBe(400)
      expect(refused.headers.get('cache-control')).toBe('no-store')
    }
    expect(call).not.toHaveBeenCalled()
    // Without a log: content that belongs to none
    await getQuery(encodeCompactContentQuery(null, [hash]))
    expect(call).toHaveBeenCalledWith('getContent', [null, [hash]])
  })

  it('compresses content for who takes only gzip, not what comes compressed already, and tells caches what the answer went by', async () => {
    const bytes = new Uint8Array(4096), hash = computeCasHash(bytes), node = { hash, encoded: encodeCasNode(bytes), partition: 'public' }
    const handler = createLogServiceHandler({ call: async () => ({ nodes: [node], absent: [] }) })
    const headersOf = async (gzip: boolean, options?: { encodings: string[] }) => {
      const { headers } = (await handler(new Request(`https://host/log/getContent?protocol=${CHRONOLOG_PROTOCOL}&${encodeCompactContentQuery('log', [hash], options)}`, { headers: gzip ? { 'accept-encoding': 'gzip' } : {} })))!
      return [headers.get('content-encoding'), headers.get('vary')]
    }
    expect(await headersOf(true)).toEqual(['gzip', 'Accept-Encoding'])
    expect(await headersOf(false)).toEqual([null, 'Accept-Encoding'])
    expect(await headersOf(true, { encodings: ['deflate-raw'] })).toEqual([null, null])
  })

  it('always uses compact GET for getContent and auto-chunks >64 hashes into parallel cacheable GETs', async () => {
    const requests: Request[] = []
    const fetch = async (url: string, init: RequestInit) => {
      requests.push(new Request(url, init))
      return new Response(encodeLogValue({ result: { nodes: [], absent: [] } }) as BodyInit, {
        headers: { 'content-type': LOG_WIRE_TYPE },
      })
    }
    const base = 'http://service.test/log'
    const client = connectLogService(base, { fetch })
    const hash = 'a'.repeat(64)
    const options = { encodings: ['deflate-raw'] }
    await client.getContent('log', publicNames([hash]), options)
    // 64 hashes fit in one compact GET URL (< 3 KiB)
    const batch64 = Array.from({ length: 64 }, (_, i) => i.toString(16).padStart(64, '0'))
    await client.getContent('log', publicNames(batch64), options)
    // 100 hashes split into 2 compact GETs (64 + 36)
    const batch100 = Array.from({ length: 100 }, (_, i) => i.toString(16).padStart(64, '0'))
    await client.getContent('log', publicNames(batch100), options)
    expect(requests.map(r => r.method)).toEqual(['GET', 'GET', 'GET', 'GET'])
    expect(requests[0]!.url).toBe(`${base}/getContent?protocol=${CHRONOLOG_PROTOCOL}&${encodeCompactContentQuery('log', [hash], options)}`)
    expect(requests[1]!.url.length).toBeLessThan(3100)
  })

  it('aborts in-flight getContent HTTP requests when options.signal aborts without putting signal on the wire', async () => {
    let seenUrl = ''
    let seenAborted = false
    const fetch = (url: string, init: RequestInit) => new Promise<Response>((_resolve, reject) => {
      seenUrl = url
      init.signal?.addEventListener('abort', () => {
        seenAborted = true
        reject(init.signal?.reason ?? new DOMException('Aborted', 'AbortError'))
      }, { once: true })
    })
    const base = 'http://service.test/log'
    const client = connectLogService(base, { fetch })
    const hash = 'b'.repeat(64)
    const ac = new AbortController()
    const pending = client.getContent('log', publicNames([hash]), { encodings: ['deflate-raw'], signal: ac.signal })
    await Promise.resolve()
    expect(seenUrl).toBe(`${base}/getContent?protocol=${CHRONOLOG_PROTOCOL}&${encodeCompactContentQuery('log', [hash], { encodings: ['deflate-raw'] })}`)
    const reason = new Error('PREEMPTED_FOR_TEST')
    ac.abort(reason)
    await expect(pending).rejects.toThrow('PREEMPTED_FOR_TEST')
    expect(seenAborted).toBe(true)
  })

  it('transports one full-sized artifact intact, keeps the batch cap and honors explicit HTTP limits', async () => {
    const service = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const { client } = overHttp(service)
    const owner = createLogIdentity()
    const { logId } = await createLog(client, { creator: owner, creatorAccountId: 'artifact-owner' })
    const node = (data: Uint8Array) => ({ hash: computeCasHash(data), encoded: encodeCasNode(data, []), partition: 'public' as const })
    const upload = (nodes: ReturnType<typeof node>[]) => signHostRequest({ to: HERE,
      action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes, roots: nodes.map(n => n.hash) },
    })
    const full = node(new Uint8Array(DEFAULT_CAS_MAX_CHUNK_BYTES))
    const request = upload([full])
    await expect(overHttp(service, { maxBodyBytes: 4 * 1024 * 1024 }).client.putContent(request)).rejects.toThrow('LOG_BODY_TOO_LARGE')
    expect(await client.putContent(request)).toEqual({ stored: 1 })
    const got = await client.getContent(logId, publicNames([full.hash]))
    expect(got.nodes[0]?.encoded.byteLength).toBe(full.encoded.byteLength)
    const half = new Uint8Array(1024 * 1024)
    await expect(client.putContent(upload([node(half), node(half.fill(1))]))).rejects.toThrow('CONTENT_BATCH_TOO_LARGE')
  })

  it('serves sessions over HTTP and goes on from its store after a restart, without replaying anything', async () => {
    const identity = createLogIdentity()
    const store = new MemoryBytesStore()
    const first = openLogServiceHost({ origins: [HERE], identity, store })
    const { client } = overHttp(first)

    const owner = createLogIdentity()
    const member = createLogIdentity()
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const ownerPseudonym = createPseudonym()
    const memberPseudonym = createPseudonym()
    const box = (logId: string, who: LogPrincipalIdentity, pseudonymSeed: Uint8Array) =>
      sealGroupLockbox({
        logId,
        group,
        epochKey: key,
        recipientHex: who.id,
        recipientWrapPublicKey: who.wrapPublicKey,
        pseudonymSeed,
      })
    const genesis = await createLog(client, {
      creator: owner, creatorAccountId: 'acct:owner',
      settings: { notes: { readers: { group }, authorTime: 'sealed' } },
      initialGroups: [groupEpoch(group, key, [ownerPseudonym.publicKey, memberPseudonym.publicKey])],
    })
    await admitPrincipal(client, genesis.logId, {
      admitter: owner,
      principalHex: member.id,
      role: 'writer',
      lockboxes: [await box(genesis.logId, member, memberPseudonym.seed)],
    })

    const session = (host: typeof client, who: LogPrincipalIdentity) =>
      new LogSession({
        logId: genesis.logId,
        identity: who,
        host,
        genesis,
        programs: [notes],
        initialBindings: [
          { topic: 'feed', programHash: notes.hash, initialState: [] },
          { topic: 'notes', programHash: notes.hash, initialState: [] },
        ],
      })
    const memberSession = session(client, member)
    expect((await memberSession.bootFromHost()).unwrappedLockboxCount).toBe(1)
    await memberSession.authorCommand({ topic: 'notes', command: 'add', input: { text: 'hidden' }, authorTimeMs: Date.now() })
    await memberSession.authorCommand({ topic: 'feed', command: 'add', input: { text: 'public' }, authorTimeMs: Date.now() })
    expect((await memberSession.syncWithHost()).pushedCount).toBe(2)

    const before = await first.boot({ logId: genesis.logId })
    await expect(first.service.pullAfter(genesis.logId, 'notes', '')).rejects.toThrow('PULL_UNAUTHORIZED')
    await expect(first.service.entriesNamed(genesis.logId, 'notes', [])).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(
      await first.service.entriesNamed(genesis.logId, 'notes', [], {
        reader: signHostRequest({ to: HERE, action: 'read', logId: genesis.logId, body: null, issuedAtMs: Date.now(), signer: member }),
      }),
    ).toEqual({ entries: [], keys: [] })

    // Restart: a new host on the same store reads what the last one committed, signatures and all
    const second = openLogServiceHost({ origins: [HERE], identity, store })
    const after = await second.boot({ logId: genesis.logId })
    expect(after.deltaEntries).toEqual(before.deltaEntries)
    const feed = async (h: LogServiceHost) => (await h.service.pullAfter(genesis.logId, '/', '')).entries.map(e => e.id)
    expect(await feed(second)).toEqual(await feed(first))

    // The restarted host keeps serving: a new device boots, and writes continue the positions
    const { client: secondClient } = overHttp(second)
    const reader = session(secondClient, member)
    expect((await reader.bootFromHost()).unwrappedLockboxCount).toBe(1)
    await reader.authorCommand({ topic: 'feed', command: 'add', input: { text: 'after restart' }, authorTimeMs: Date.now() })
    expect((await reader.syncWithHost()).pushedCount).toBe(1)
    expect(await feed(second)).toHaveLength(2)
  })

  it('opens a log by reading its head records, however long its history', async () => {
    // Count the records a fresh service reads to open a log and sequence one more entry
    const coldStart = async (history: number): Promise<{ readonly records: number; readonly index: number }> => {
      const store = new MemoryBytesStore()
      const identity = createLogIdentity()
      const owner = createLogIdentity()
      const writer = openLogServiceHost({ origins: [HERE], identity, store })
      const genesis = await createLog(writer, {
        creator: owner,
      })
      const session = new LogSession({
        logId: genesis.logId, identity: owner, host: writer, genesis, programs: [notes],
        initialBindings: [{ topic: 'feed', programHash: notes.hash, initialState: [] }],
      })
      for (let i = 0; i < history; i++) await session.authorCommand({ topic: 'feed', command: 'add', input: { i }, authorTimeMs: Date.now() })
      await session.syncWithHost()
      // Reads of the domain's Negentropy index (a B+tree) grow with its height, the rest not at all
      // The service's cursor at the end of what it holds
      let tip = ''
      for (;;) {
        const page = await writer.pullAfter(genesis.logId, '/', tip)
        tip = page.next
        if (!page.more) break
      }
      let reads = 0
      let indexReads = 0
      const count = (key: string) => (key.includes('/n/') ? indexReads++ : reads++)
      const counted: BytesStore = {
        ...store,
        get: key => (count(key), store.get(key)),
        put: (key, value) => store.put(key, value),
        putMany: entries => store.putMany(entries),
        conditionalBatch: (condition, changes) => store.conditionalBatch(condition, changes),
        deleteMany: keys => store.deleteMany(keys),
        async *iteratePrefix(prefix, options) {
          for await (const e of store.iteratePrefix(prefix, options)) {
            count(e.key)
            yield e
          }
        },
      }
      // A fresh service on the same store sequences one more entry and serves it
      const reopened = openLogServiceHost({ origins: [HERE], identity, store: counted })
      const publicFact = written(owner, { logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'feed', command: 'add', input: { last: true } }] })
      expect((await handIn(reopened, genesis.logId, { domain: '/', ...publicFact })).ok).toBe(true)
      expect((await reopened.pullAfter(genesis.logId, '/', tip)).entries).toHaveLength(1)
      return { records: reads, index: indexReads }
    }
    const short = await coldStart(3)
    const long = await coldStart(120)
    expect(long.records).toBe(short.records)
    expect(long.index).toBeLessThanOrEqual(short.index + 1)
  })

  it('takes an authority fact at the tip without folding the authority again: the same registers, the same work at 5 and 45 members', async () => {
    const store = new MemoryBytesStore()
    // Authority records the service reads back from its store (a fold of the whole authority reads them all)
    let authorityReads = 0
    const iterate = store.iteratePrefix.bind(store)
    store.iteratePrefix = async function* (prefix: string) {
      for await (const e of iterate(prefix)) { if (e.key.includes('/authority/')) authorityReads++; yield e }
    }
    const owner = createLogIdentity()
    const service = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
    const genesis = await createLog(service, { creator: owner })
    let t = Date.now()
    const admission = (authorTimeMs: number) => createAuthorityEntry({
      logId: genesis.logId, author: owner, authorTimeMs,
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader'),
    })
    // Signature checks (memo hits included), hashes and authority records read back for one admission
    // at the tip: a fold of the whole authority reads every fact again, however it checks them
    const checksFor = async (): Promise<{ checks: number; hashes: number; reads: number }> => {
      const count = () => { const c = perfCounters(); return { checks: (c['mldsa65.verify'] ?? 0) + (c['mldsa65.memo'] ?? 0), hashes: c['sha256Sync'] ?? 0, reads: authorityReads } }
      const before = count()
      expect((await handIn(service, genesis.logId, { domain: 'authority', ...admission(++t) })).ok).toBe(true)
      const after = count()
      return { checks: after.checks - before.checks, hashes: after.hashes - before.hashes, reads: after.reads - before.reads }
    }
    for (let i = 0; i < 4; i++) expect((await handIn(service, genesis.logId, { domain: 'authority', ...admission(++t) })).ok).toBe(true)
    const at5 = await checksFor()
    for (let i = 0; i < 40; i++) expect((await handIn(service, genesis.logId, { domain: 'authority', ...admission(++t) })).ok).toBe(true)
    const at45 = await checksFor()
    expect(at45).toEqual(at5)
    // The incrementally kept registers equal a fold from the store: a fresh service over a copy of
    // the store takes the same facts (one at the tip, then one dated inside the history) to the same rows
    const copy = new MemoryBytesStore()
    await copy.putMany(await store.entries())
    const cold = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: copy })
    for (const fact of [admission(++t), admission(t - 20)]) {
      const warmRes = await handIn(service, genesis.logId, { domain: 'authority', ...fact })
      const coldRes = await handIn(cold, genesis.logId, { domain: 'authority', ...fact })
      expect(warmRes.ok && coldRes.ok).toBe(true)
      const rows = async (of: MemoryBytesStore) => (await of.entries()).filter(({ key }) => key.startsWith(LogStoreKeys.authorityRows(genesis.logId))).map(({ key, value }) => [key, bytesToHex(value)]).sort()
      expect(await rows(store)).toEqual(await rows(copy))
    }
  })

  it('writes nothing for a call that fails', async () => {
    const store = new MemoryBytesStore()
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
    const owner = createLogIdentity()
    const group = 'e'.repeat(64)
    // The lockbox names an epoch the creator's facts do not start: the log is not opened at all
    const stray = await sealGroupLockbox({
      logId: '0'.repeat(64), group, epochKey: generateEpochKey(),
      recipientHex: owner.id, recipientWrapPublicKey: owner.wrapPublicKey,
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

  it('signed reads never touch SQLite nonces, nor write anything', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    const keys: string[] = [], sweepRows: number[] = []
    let writes = 0
    const store = createSqlLogStorage({
      all(sql, params) {
        keys.push(String(params[0]))
        const rows = db.prepare(sql).all(...params)
        if (params[0] === 'nonce-expiry/') sweepRows.push(rows.length)
        return rows
      },
      run(sql, params) { writes++; keys.push(String(params[0])); db.prepare(sql).run(...params) },
    })
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
    const owner = createLogIdentity()
    try {
      const { logId } = await createLog(host, { creator: owner, settings: { notes: { readers: { group: 'd4'.repeat(32) } } } })
      const bytes = new Uint8Array([42]), hash = computeCasHash(bytes)
      const signed = { logId, signer: owner, issuedAtMs: Date.now() }
      const put = () => signHostRequest({ to: HERE, ...signed, action: 'put_content', body: { nodes: [{ hash, encoded: encodeCasNode(bytes), partition: 'public' as const }], roots: [hash] } })
      await host.putContent(put())
      await host.putContent(put())
      expect(sweepRows).toEqual([0, 0])
      expect(await host.service.hasCasNode(hash)).toBe(true)
      expect((await host.getContent(logId, publicNames([hash]))).nodes).toHaveLength(1)
      const publicFact = written(owner, { logId, domain: '/', at: signed.issuedAtMs, commands: [{ topic: 'app', command: 'add', input: { ref: `cas:sha256-${hash}` } }], content: [hash] })
      expect((await handIn(host, logId, { domain: '/', ...publicFact })).ok).toBe(true)
      expect(await host.holdsContent(logId, publicNames([hash]))).toEqual({ held: [hash] })
      await host.publishCheckpoint(logId, await rootSaidBy(owner, host.address, { logId, domain: '/', throughMs: signed.issuedAtMs, root: hash, bundle: { refs: [hash], roots: [hash] } }))
      const readStart = keys.length
      writes = 0
      await host.boot({ logId, reader: bootAs(owner, logId, signed.issuedAtMs) })
      const signPull = () => signHostRequest({ to: HERE, ...signed, action: 'read', body: null })
      const reader = signPull()
      await host.pullAfter(logId, 'notes', '', { reader })
      await host.pullAfter(logId, 'notes', '', { reader })
      await host.compareCopies(logId, { notes: { v: 1, ranges: [] } }, { reader: signPull() })
      await host.entriesNamed(logId, 'notes', [], { reader: signPull() })
      const box = { group: 'team', epoch: 'ab'.repeat(32), recipientHex: owner.id }
      await host.fetchLockbox(logId, signHostRequest({ to: HERE, ...signed, action: 'fetch_lockbox', body: box }))
      await host.lockboxPresence(logId, signHostRequest({ to: HERE, ...signed, action: 'lockbox_presence', body: { epochs: [] } }))
      await host.listLockboxes(logId, signHostRequest({ to: HERE, ...signed, action: 'list_lockboxes', body: { recipientHex: owner.id } }))
      expect(writes).toBe(0)
      expect(keys.slice(readStart).filter(k => k.startsWith('nonce'))).toEqual([])
      expect(await host.deleteLog(signHostRequest({ to: HERE, ...signed, action: 'delete_log', body: {} }))).toMatchObject({ deletedNodes: 1 })
    } finally { db.close() }
  })

  it('a warm transfer cannot grant another log access or expose mutable cache bytes', async () => {
    const owner = createLogIdentity()
    const host = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(),
      content: [contentInStore({ store: new MemoryBytesStore(), whole: async hashes => hashes.map(() => false) })] })
    const { logId } = await createLog(host, { creator: owner })
    const other = await createLog(host, { creator: createLogIdentity() })
    const bytes = Uint8Array.of(17)
    const hash = computeCasHash(bytes)
    const node = { hash, encoded: encodeCasNode(bytes), partition: 'public' as const }
    await host.putContent(signHostRequest({ to: HERE, action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(),
      body: { nodes: [node], roots: [hash] } }))
    const first = await host.getContent(logId, [hash])
    first.nodes[0]!.encoded.fill(0)
    expect(await host.getContent(logId, [hash])).toEqual({ nodes: [node], absent: [] })
    expect(await host.getContent(other.logId, [hash])).toEqual({ nodes: [], absent: [hash] })
  })

  it.each(['refuses it', 'stores it and fails then'])('answers a submit after its commit: if the store %s, a device sends the entry again by itself, over a restart too, and the log holds it once', async kind => {
    const store = new MemoryBytesStore(), kept = new MemoryBytesStore(), owner = createLogIdentity(), identity = createLogIdentity()
    const host = openLogServiceHost({ origins: [HERE], identity, store })
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'owner', finality: notaryPolicy(identity.publicKeyHex, { quietMs: 20, intervalMs: 0 }),
    })
    const { logId } = genesis
    const sent: Parameters<LogServiceApi['submitEntries']>[1][] = []
    const link = new Proxy(host, { get: (target, name) => name !== 'submitEntries' ? Reflect.get(target, name) as unknown : (id: string, params: typeof sent[0]) => {
      sent.push(params)
      return target.submitEntries(id, params)
    } })
    const open = () => LogApplicationSession.open({ genesis, identity: owner, host: link, store: kept, syncIntervalMs: 50 })
    const stored = async (from: LogServiceHost) => (await from.pullAfter(logId, '/', '')).entries.map(e => e.id)
    let app = await open()
    await app.sync()
    const module = await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text] }; }, query(s) { return s ?? []; } };'), [], 'public')
    expect((await app.session.bindTopic({ topic: 'notes', module: `cas:sha256-${module}` })).ok).toBe(true)
    await (await app.write('notes', 'add', { text: 'before' })).finalized()
    const heard: string[] = []
    host.service.signalListener = (_id, signal) => heard.push(JSON.stringify(signal.payload))
    const commit = store.conditionalBatch.bind(store)
    let fails = true, failed = 0
    store.conditionalBatch = async (condition, changes) => {
      if (!fails) return commit(condition, changes)
      failed++
      if (kind !== 'refuses it') { fails = false; await commit(condition, changes) }
      throw new Error('store unavailable')
    }
    sent.length = 0
    await app.write('notes', 'add', { text: 'mine' })
    await vi.waitFor(() => { expect(failed).toBeGreaterThan(0) }, 10_000)
    const factId = said(sent[0]!.items[0]!.entry).id
    expect(heard.join()).not.toContain(factId)
    if (kind === 'refuses it') {
      await vi.waitFor(() => { expect(failed).toBeGreaterThan(1) }, 10_000)
      expect(await stored(host)).not.toContain(factId)
      expect(app.status.pendingOperations).toBe(1)
      await app.close()
      app = await open()
      expect(app.status.pendingOperations).toBe(1)
      expect(await app.query('notes', null)).toEqual(['before', 'mine'])
      fails = false
    }
    await vi.waitFor(() => { expect(app.status.pendingOperations).toBe(0) }, 10_000)
    // Once more to the running service, then from one that opens the store anew
    expect(await host.submitEntries(logId, sent.at(-1)!)).toMatchObject([{ ok: true, entry: { id: factId } }])
    const fresh = openLogServiceHost({ origins: [HERE], identity, store })
    for (const service of [host, fresh]) expect((await stored(service)).filter(id => id === factId)).toEqual([factId])
    await app.close()
  }, 30_000)

  it('a failed commit leaves neither content nor a word of it', async () => {
    const store = new MemoryBytesStore(), owner = createLogIdentity()
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
    const { logId } = await createLog(host, { creator: owner })
    const node = (byte: number) => {
      const bytes = Uint8Array.of(byte)
      return { hash: computeCasHash(bytes), encoded: encodeCasNode(bytes), partition: 'public' as const }
    }
    const keep = node(1), fresh = node(2)
    const put = (nodes: typeof keep[]) => signHostRequest({ to: HERE, action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes, roots: nodes.map(n => n.hash) } })
    await host.putContent(put([keep]))
    vi.spyOn(store, 'conditionalBatch').mockImplementationOnce(async () => {
      // A read while the commit is on its way sees what is stored
      expect(await store.keys(`content/${keep.hash}/`)).toHaveLength(1)
      expect(await store.keys(`content/${fresh.hash}/`)).toEqual([])
      throw new Error('store unavailable')
    })
    const retry = put([keep, fresh])
    await expect(host.putContent(retry)).rejects.toThrow('store unavailable')
    expect(await host.getContent(logId, publicNames([keep.hash, fresh.hash]))).toMatchObject({ nodes: [keep], absent: [fresh.hash] })
    expect(await store.get(`cas/pub/${fresh.hash}`)).toBeNull()
    await host.putContent(retry)
    expect((await host.getContent(logId, publicNames([fresh.hash]))).absent).toEqual([])
    await host.deleteLog(signHostRequest({ to: HERE, action: 'delete_log', logId, signer: owner, issuedAtMs: Date.now(), body: {} }))
    expect(await store.keys(`log/${logId}/`)).toEqual([`log/${logId}/meta`])
    expect([...await store.keys('cas/'), ...await store.keys('content/')]).toEqual([])
  })

  it('sweeps at most 64 expired SQL nonce rows without discarding renewed nonces', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec(LOG_STORAGE_SCHEMA_SQL)
    const sweepRows: number[] = []
    const store = createSqlLogStorage({
      all(sql, params) {
        const rows = db.prepare(sql).all(...params)
        if (params[0] === 'nonce-expiry/') sweepRows.push(rows.length)
        return rows
      },
      run(sql, params) { db.prepare(sql).run(...params) },
    })
    const owner = createLogIdentity(), identity = createLogIdentity()
    const now = Date.now()
    const open = () => openLogServiceHost({ origins: [HERE], store, identity, now: () => now })
    const host = open()
    try {
      const { logId } = await createLog(host, { creator: owner })
      const renewed = signHostRequest({ to: HERE, action: 'put_content', logId, signer: owner, issuedAtMs: now, body: { nodes: [], roots: [] } })
      // Its previous, already-expired use lies beyond the first GC page.
      const key = `request:${logId}:${owner.id}:${renewed.nonce}`
      await store.put(LogStoreKeys.nonce(key), encodeRecord(now - 1))
      await store.put(LogStoreKeys.nonceExpiry(now - 1, key), encodeRecord(1))
      for (let i = 0; i < 80; i++) await store.put(LogStoreKeys.nonceExpiry(1, `test${i}`), encodeRecord(1))
      await host.putContent(renewed)
      await expect(open().putContent(renewed)).rejects.toThrow('REQUEST_REPLAYED')
      expect(sweepRows).toEqual([64, 16])
    } finally { db.close() }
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
    const first = openLogServiceHost({ origins: [HERE], identity, now: fixedNow, store: createSqlLogStorage(runner) })
    const owner = createLogIdentity()
    const genesis = await createLog(first, { creator: owner })
    await admitPrincipal(first, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
    expect(transactions).toBeGreaterThanOrEqual(2)
    const reopened = openLogServiceHost({ origins: [HERE], identity, now: fixedNow, store: createSqlLogStorage(runner) })
    expect(await reopened.boot({ logId: genesis.logId })).toEqual(await first.boot({ logId: genesis.logId }))
    const storage = createSqlLogStorage(runner)
    await storage.put('cas/pub/x', new Uint8Array([1]))
    expect(await storage.compareAndSwap!('cas/pub/x', new Uint8Array([2]), new Uint8Array([3]))).toBe(false)
    expect(await storage.keys!('cas/pub/')).toContain('cas/pub/x')
  })

  it('serves only the methods it is given, by POST, with argument lists', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const { handler } = overHttp(host, { methods: ['info', 'boot'] })
    const post = (path: string, body: unknown) => handler(new Request(spoken(`http://service.test${path}`), { method: 'POST', headers: { 'content-type': LOG_WIRE_TYPE }, body: encodeLogValue(body) as BodyInit }))
    expect((await post('/log/info', []))!.status).toBe(200)
    expect((await post('/log/openLog', []))!.status).toBe(404)
    expect((await post('/log/issueJoinAttestation', []))!.status).toBe(404)
    expect((await post('/log/info', { a: 1 }))!.status).toBe(400)
    expect((await handler(new Request(spoken('http://service.test/log/info'))))!.status).toBe(405)
    expect(await handler(new Request('http://service.test/elsewhere'))).toBeNull()
  })

  it('escapes single-key wire tag collisions, keeps __proto__ as data, and enforces streaming byte cap', async () => {
    expect(decodeLogWire(encodeLogWire({ $n: 'not-a-bigint', nested: { $b: 'plain' } }))).toEqual({
      $n: 'not-a-bigint',
      nested: { $b: 'plain' },
    })
    const decoded = decodeLogWire('{"__proto__":{"polluted":true},"ok":1}') as Record<string, unknown>
    expect(decoded.ok).toBe(1)
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(decoded.polluted).toBeUndefined()
    expect(Object.keys(decoded)).toEqual(['__proto__', 'ok'])

    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const { handler } = overHttp(host, { maxBodyBytes: 64 })
    const multiByteBody = encodeLogValue(['€'.repeat(30)]) // 30 chars -> 90 UTF-8 bytes (> 64)
    const res = await handler(new Request(spoken('http://service.test/log/info'), { method: 'POST', headers: { 'content-type': LOG_WIRE_TYPE }, body: multiByteBody as BodyInit }))
    expect(res!.status).toBe(413)
  })

  it('requires reader auth for compareCopies on private domains', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      settings: { secret: { readers: { group: 'ee'.repeat(32) } } },
    })
    const emptyMsg = { secret: { v: 1 as const, ranges: [] } }
    await expect(host.compareCopies(genesis.logId, emptyMsg)).rejects.toThrow('PULL_UNAUTHORIZED')
    const reader = signHostRequest({ to: HERE, action: 'read', logId: genesis.logId, body: null, issuedAtMs: Date.now(), signer: owner })
    const rec = await host.compareCopies(genesis.logId, emptyMsg, { reader })
    expect(rec.domains['secret']!.haveIds).toEqual([])
  })

  it('fails a call the service never answers with LOG_SERVICE_TIMEOUT, so the next sync can retry', async () => {
    const hung = (_input: string, init: RequestInit) =>
      new Promise<Response>((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))))
    const client = connectLogService('http://service.test/log', { fetch: hung, timeoutMs: 50, signals: false })
    await expect(client.info()).rejects.toThrow('LOG_SERVICE_TIMEOUT')
  })

  it('sends frames only on an answered signal stream: it waits for one opening, takes the refusal, and never sends one by request', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    let seq = 0
    const guest = createLogIdentity()
    const frame = (signer = owner) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId, author: signer.id, session: 'ef'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
        topic: 'presence', to: null, body: { kind: 'clear', text: '"here"' },
      }).bytes
    }
    const served = signalService(host)
    // A frame waits for a stream at most `timeoutMs` (here 300 ms) before it fails
    const client = connectLogService('http://service.test/log', { fetch: served.fetch, signals: served.Socket, timeoutMs: 300 })
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer: owner, issuedAtMs: Date.now(), body: {} })
    // No stream: the frame fails, with no request
    await expect(client.relaySignalFrame!(logId, frame(), null)).rejects.toThrow('SIGNAL_STREAM_UNAVAILABLE')
    // A stream opening and not answered yet: the frame waits for it, then goes over it
    let release = () => {}
    served.state.hold = new Promise<void>(resolve => { release = resolve })
    const stop = new AbortController()
    const watching = client.watchSignals!(poll(), () => {}, stop.signal)
    const early = client.relaySignalFrame!(logId, frame(), null, [[KEY_SCHEME, owner.publicKey]])
    await new Promise(resolve => setTimeout(resolve, 20))
    release()
    await expect(early).resolves.toMatchObject({ seq: 1 })
    await expect(client.relaySignalFrame!(logId, frame(), null)).resolves.toMatchObject({ seq: 2 })
    expect(served.sockets[0]!.sent).toMatchObject([{ logId }, { relay: 1 }, { relay: 2 }])
    // The service's refusal is the call's
    await expect(client.relaySignalFrame!(logId, frame(guest), null)).rejects.toThrow('SIGNAL_AUTHOR_UNKNOWN')
    await expect(client.relaySignalFrame!(logId, frame(guest), null, [[KEY_SCHEME, guest.publicKey]])).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    // A stream that closes before it answers a frame: the frame fails, and is not sent again by request
    served.state.dropRelays = true
    await expect(client.relaySignalFrame!(logId, frame(), null)).rejects.toThrow('SIGNAL_STREAM_CLOSED')
    await watching
    expect(served.requests).toEqual([])
    stop.abort()
  })

  it('opens another stream within the cap when the socket drops, and presence arrives on it with no request', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), member = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.id, role: 'reader' })
    const forA = signalService(host), forB = signalService(host)
    const open = (identity: LogPrincipalIdentity, served: ReturnType<typeof signalService>) => LogApplicationSession.open({
      genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0,
      host: connectLogService('http://service.test/log', { fetch: served.fetch, signals: served.Socket }),
    })
    const a = await open(owner, forA), b = await open(member, forB)
    try {
      await a.sync()
      await b.sync()
      const signalRequests = () => [...forA.requests, ...forB.requests].filter(path => /Signal/u.test(path))
      a.presence.start()
      b.presence.start()
      await vi.waitFor(() => expect(b.presence.get(owner.id)?.online).toBe(true), { timeout: 5_000 })
      // b's socket drops: it opens another within the first retry (250 ms, a quarter more at most)
      const before = forB.sockets.length
      const droppedAt = Date.now()
      forB.drop()
      await vi.waitFor(() => expect(forB.sockets.length).toBe(before + 1), { timeout: 2_000, interval: 10 })
      expect(Date.now() - droppedAt).toBeLessThan(1_000)
      // a's presence reaches b on the new stream
      await a.presence.set({ name: 'ada' })
      await vi.waitFor(() => expect(b.presence.get(owner.id)?.state).toEqual({ name: 'ada' }), { timeout: 5_000 })
      expect(signalRequests()).toEqual([])
    } finally {
      await a.close()
      await b.close()
    }
  })

  it('lets an anonymous guest send, read and watch signals when anyone can write', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const { logId } = await createLog(host, {
      creator: owner,
      // Anyone writes to `app` (a write grant on the topic); the page itself grants signed-in writers
      initialAuthority: [grant(ANYONE, 'writer', 'topic:app')],
    })
    let seq = 0
    const send = (signer: LogPrincipalIdentity, text: string) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId, author: signer.id, session: 'cd'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
        topic: 'presence', to: null, body: { kind: 'clear', text: JSON.stringify(text) },
      }).bytes
    }
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    const hello = send(owner, 'hello')
    await host.relaySignalFrame(logId, hello, null)
    await expect(host.relaySignalFrame(logId, send(guest, 'here'), null, [[KEY_SCHEME, guest.publicKey]])).resolves.toMatchObject({ seq: 2 })
    const signals = [{ from: owner.id, payload: { f: hello } }]
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.id, cursor: 2, signals })
    expect(await host.service.canReadLog(logId, guest.id)).toBe(true)
  })

  it('relays a signed signal frame on the frame\'s own signature, and refuses a forged, misaddressed, replayed or outsider\'s frame', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const outsider = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner, initialAuthority: admitAs(member.publicKeyHex, 'reader') })
    let seq = 0
    const frame = (signer: LogPrincipalIdentity, to: PrincipalId | null, signedLogId = logId) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId: signedLogId, author: signer.id, session: 'ab'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
        topic: 'chat', to, body: { kind: 'clear', text: '"hi"' },
      }).bytes
    }
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer: member, issuedAtMs: Date.now(), body: {} })
    // Addressed to the member: relayed to it, as the frame itself
    const addressed = frame(owner, member.id)
    await expect(host.relaySignalFrame(logId, addressed, member.id)).resolves.toMatchObject({ seq: 1 })
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [{ from: owner.id, to: member.id, topic: 'chat', payload: { f: addressed } }] })
    // The same frame again is a replay
    await expect(host.relaySignalFrame(logId, addressed, member.id)).rejects.toThrow('SIGNAL_REQUEST_REPLAYED')
    // Handed to another recipient than the one it names
    await expect(host.relaySignalFrame(logId, frame(owner, member.id), owner.id)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    await expect(host.relaySignalFrame(logId, frame(owner, member.id), null)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    // A group frame may go to any one member
    await expect(host.relaySignalFrame(logId, frame(owner, null), member.id)).resolves.toMatchObject({ seq: 2 })
    // A forged signature, a frame of another log, and an outsider's frame
    const forged = frame(owner, null)
    forged[forged.length - 10]! ^= 1
    await expect(host.relaySignalFrame(logId, forged, null)).rejects.toThrow('SIGNAL_REQUEST_INVALID')
    await expect(host.relaySignalFrame(logId, frame(owner, null, 'f'.repeat(64)), null)).rejects.toThrow('SIGNAL_REQUEST_INVALID')
    await expect(host.relaySignalFrame(logId, frame(outsider, null), null)).rejects.toThrow('SIGNAL_AUTHOR_UNKNOWN')
    await expect(host.relaySignalFrame(logId, frame(outsider, null), null, [[KEY_SCHEME, outsider.publicKey]])).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    // Another one to the member
    const again = frame(owner, member.id)
    await expect(host.relaySignalFrame(logId, again, member.id)).resolves.toMatchObject({ seq: 3 })
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [{ payload: { f: addressed } }, { seq: 2 }, { to: member.id, payload: { f: again } }] })
    // A listed id of another than the frame names
    await expect(host.relaySignalFrame(logId, frame(owner, member.id), owner.id)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    // On a public log anyone may listen, so a guest is written to as well, and only the one named gets it
    await expect(host.relaySignalFrame(logId, frame(owner, outsider.id), outsider.id)).resolves.toMatchObject({ seq: 4 })
    expect((await host.service.authorizeSignalWatch(poll())).signals).toHaveLength(3)
    // A recipient is named by its id, never by its key
    await expect(host.relaySignalFrame(logId, frame(owner, member.id), member.publicKeyHex)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
  })

  it.each([
    { who: null, privateDefault: false, suspended: false },
    { who: 'signed-in', privateDefault: false, suspended: false },
    { who: 'anyone', privateDefault: true, suspended: false },
    { who: 'anyone', privateDefault: false, suspended: true },
  ] as const)('restricts sending but permits watching a public default domain: guests=$who, private default=$privateDefault, suspended=$suspended', async ({ who, privateDefault, suspended }) => {
    const host = openLogServiceHost({
    origins: [HERE],
      identity: createLogIdentity(), store: new MemoryBytesStore(),
      suspendedAccount: (_logId, account) => suspended && account === 'owner',
    })
    const owner = createLogIdentity()
    const signer = suspended ? owner : createLogIdentity()
    // Guests write to the public topic (a grant on it, not on the page: it gives no read of the page)
    const topic = privateDefault ? 'topic:feed' : 'topic:app'
    const { logId } = await createLog(host, {
      creator: owner, creatorAccountId: 'owner',
      powers: who === null ? [] : [openTo(who === 'anyone' ? ANYONE : ACCOUNTS, 'writer', topic)],
      ...(privateDefault ? { settings: { '/': { readers: { group: 'ee'.repeat(32) } }, feed: { readers: 'public' } } } : {}),
    })
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer, issuedAtMs: Date.now(), body: {} })
    const issuedAtMs = Date.now()
    const frame = signLogSignalFrame(signer.signingSeed, {
      logId, author: signer.id, session: 'ef'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
      topic: 'presence', to: null, body: { kind: 'clear', text: '"here"' },
    }).bytes
    await expect(host.relaySignalFrame(logId, frame, null, [[KEY_SCHEME, signer.publicKey]])).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    if (!privateDefault && !suspended) {
      await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: signer.id, signals: [] })
      expect(await host.service.canReadLog(logId, signer.id)).toBe(true)
      return
    }
    await expect(host.service.authorizeSignalWatch(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    expect(await host.service.canReadLog(logId, signer.id)).toBe(false)
  })

  it('backs off unauthorized signal watches and resumes on an authority grant', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const group = 'a'.repeat(64), key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, initialGroups: [groupEpoch(group, key)], settings: { '/': { readers: { group } } } })
    const { logId } = genesis
    const attempts: string[] = []
    const watchSignals: LogServiceApi['watchSignals'] = async (request, onSignals, signal) => {
      attempts.push('watch')
      onSignals(await host.service.authorizeSignalWatch(request))
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
    }
    const client: LogServiceApi = { ...host, watchSignals }
    const sender = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    sender.session.setGroupKey(group, key)
    await sender.sync()
    const app = await LogApplicationSession.open({ genesis, identity: guest, host: client, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    vi.useFakeTimers()
    const stream = app.signals.subscribe()[Symbol.asyncIterator]()
    try {
      const next = stream.next()
      await vi.waitFor(() => expect(attempts).toEqual(['watch']))
      await vi.advanceTimersByTimeAsync(5_000)
      await app.sync() // No authority change: stay asleep.
      expect(attempts).toEqual(['watch'])
      await vi.advanceTimersByTimeAsync(20_000) // One retry at 10s; the next isn't due until 30s.
      expect(attempts).toEqual(['watch', 'watch'])
      await admitPrincipal(host, logId, { admitter: owner, principalHex: guest.id, role: 'reader' })
      app.session.setGroupKey(group, key)
      await sender.signals.send('presence', 'hello')
      await app.sync()
      await vi.advanceTimersByTimeAsync(0)
      expect(attempts[2]).toBe('watch')
      await expect(next).resolves.toMatchObject({ value: { topic: 'presence', payload: 'hello' } })
    } finally {
      await app.close()
      await sender.close()
      await stream.return?.()
      vi.useRealTimers()
    }
  })

  it('stops serving a suspended account at once: no pulls, no writes, until the host lifts it', async () => {
    const suspended = new Set<string>()
    const host = openLogServiceHost({
    origins: [HERE],
      identity: createLogIdentity(),
      store: new MemoryBytesStore(),
      suspendedAccount: (_logId, accountId) => suspended.has(accountId),
    })
    const owner = createLogIdentity()
    const group = 'e'.repeat(64)
    const key = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'agent:a1',
      settings: { notes: { readers: { group } } },
      initialGroups: [groupEpoch(group, key, [pseudonym.publicKey])],
    })
    const pull = () =>
      host.service.pullAfter(genesis.logId, 'notes', '', {
        reader: signHostRequest({ to: HERE, action: 'read', logId: genesis.logId, body: null, issuedAtMs: Date.now(), signer: owner }),
      })
    await expect(pull()).resolves.toBeDefined()
    suspended.add('agent:a1')
    await expect(pull()).rejects.toThrow('PULL_UNAUTHORIZED:PRINCIPAL_SUSPENDED')
    expect(await host.service.canReadLog(genesis.logId, owner.id)).toBe(false)
    const fact = written(owner, { logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'feed', command: 'add', input: {} }] })
    const [refused] = await host.service.submitEntries(genesis.logId, { domain: '/', items: [fact] })
    expect(refused).toMatchObject({ ok: false, code: 'PRINCIPAL_SUSPENDED' })
    suspended.delete('agent:a1')
    await expect(pull()).resolves.toBeDefined()
    expect(await host.service.canReadLog(genesis.logId, owner.id)).toBe(true)
  })

  it.each(['in process', 'over HTTP'])('takes nothing a suspended account signs, whichever way it comes: %s', async way => {
    const suspended = new Set<string>(), at = Date.now(), [owner, phone, other, laptop] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const identity = createLogIdentity(), host = openLogServiceHost({ origins: [HERE], identity, store: new MemoryBytesStore(), suspendedAccount: (_logId, accountId) => suspended.has(accountId) })
    const { logId } = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner', createdAtMs: at - 1_000, trustedIssuers: [identity.publicKeyHex],
      powers: [{ who: 'grp:accounts', may: ['role:writer'], at: '/' }], settings: { '/': { readers: { group: 'e'.repeat(64) } } }, initialGroups: [groupEpoch('e'.repeat(64), generateEpochKey())],
      initialAuthority: admitAs(phone.publicKeyHex, 'admin', 'agent:a1'),
    })
    const service: LogServiceApi = way === 'in process' ? host.service : overHttp(host).client
    let n = 0
    const change = (signer = phone) => createAuthorityEntry({ logId, author: signer, authorTimeMs: at + n++, assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
    const vote = async (signer = phone) => signedVote(signer, { logId, domain: 'authority', at: at + n++ })
    const attestation = host.service.issueJoinAttestation(logId, { deviceHex: laptop.publicKeyHex, accountId: 'agent:a1', issuedAtMs: at })
    const join = () => createAuthorityEntry({ logId, author: laptop, authorTimeMs: Date.now(), assertions: [{ relation: 'join', attestation: { ...attestation, accountId: 'agent:a1' } }] })
    suspended.add('agent:a1')
    const refused = { ok: false, code: 'PRINCIPAL_SUSPENDED' }
    expect(await handIn(service, logId, { domain: 'authority', ...change() })).toMatchObject(refused)
    expect(await service.selfAdmit(logId, change())).toMatchObject(refused)
    expect(await service.submitTogether(logId, { entries: [{ domain: 'authority', ...change(owner) }, { domain: 'authority', ...change() }] })).toMatchObject({ ok: false, index: 1, refusal: refused })
    expect(await service.submitEntries(logId, { domain: votesDomain('authority'), items: [await vote()] })).toMatchObject([refused])
    // A new device of theirs
    expect(await service.selfAdmit(logId, join())).toMatchObject(refused)
    expect(await host.service.canReadLog(logId, phone.id)).toBe(false)
    // Whoever doesn't read the log gets no words about it, only the code and what they themselves lack
    const stranger = await handIn(service, logId, { domain: 'authority', ...change(other) }) as { ok: false; code: string; reason: string }
    expect(stranger).toMatchObject({ ok: false, code: stranger.code, reason: stranger.code })
    expect(JSON.stringify(await handIn(service, logId, { domain: 'authority', ...change() }))).not.toMatch(/agent:a1|standing/u)
    expect((await service.pullAfter(logId, 'authority', '', { reader: signHostRequest({ to: service.address, action: 'read', logId, body: null, issuedAtMs: Date.now(), signer: owner }) })).entries.filter(e => said(e.entry!).by === phone.id)).toEqual([])
    // Others go on, and so does this one once the host serves it again
    expect(await handIn(service, logId, { domain: 'authority', ...change(owner) })).toMatchObject({ ok: true })
    suspended.clear()
    expect(await handIn(service, logId, { domain: 'authority', ...change() })).toMatchObject({ ok: true })
    expect(await service.submitEntries(logId, { domain: votesDomain('authority'), items: [await vote()] })).toMatchObject([{ ok: true }])
    expect(await service.selfAdmit(logId, join())).toMatchObject({ ok: true })
  })

  it('answers a retry of a fact it holds with that entry, though the author was suspended since', async () => {
    const suspended = new Set<string>()
    const host = openLogServiceHost({
    origins: [HERE],
      identity: createLogIdentity(),
      store: new MemoryBytesStore(),
      suspendedAccount: (_logId, accountId) => suspended.has(accountId),
    })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'agent:a2' })
    const fact = (n: number) => written(owner, { logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'feed', command: 'add', input: { n } }] })
    const first = fact(1)
    // Stored, and its answer lost: the author retries the same signed fact
    const [stored] = await host.service.submitEntries(genesis.logId, { domain: '/', items: [first] })
    expect(stored).toMatchObject({ ok: true })
    suspended.add('agent:a2')
    const [retried] = await host.service.submitEntries(genesis.logId, { domain: '/', items: [first] })
    expect(retried).toMatchObject({ ok: true, entry: { id: (stored as { readonly entry: { readonly id: string } }).entry.id } })
    // Nearest other: a new fact of the suspended author is refused
    const [fresh] = await host.service.submitEntries(genesis.logId, { domain: '/', items: [fact(2)] })
    expect(fresh).toMatchObject({ ok: false, code: 'PRINCIPAL_SUSPENDED' })
  })
})

it('marks complete explicitly retained roots in putContent so holdsContent reports them immediately, and omits incomplete roots', async () => {
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const leafHash = await cas.put(new TextEncoder().encode('leaf'), [], 'public')
  const rootHash = await cas.put(new TextEncoder().encode('root'), [leafHash], 'public')
  const brokenHash = await cas.put(new TextEncoder().encode('broken'), ['a'.repeat(64)], 'public')
  const leafWire = (await cas.getTransferBody(leafHash))!.body
  const rootWire = (await cas.getTransferBody(rootHash))!.body
  const brokenWire = (await cas.getTransferBody(brokenHash))!.body

  // Upload leaf in batch 1, then complete root in batch 2; an incomplete root is refused and omitted
  await host.putContent(signHostRequest({
    to: HERE,
    logId, signer: owner, action: 'put_content', issuedAtMs: Date.now(),
    body: { nodes: [{ hash: leafHash, encoded: leafWire, partition: 'public' }], roots: [] },
  }))
  await host.putContent(signHostRequest({
    to: HERE,
    logId, signer: owner, action: 'put_content', issuedAtMs: Date.now(),
    body: {
      nodes: [{ hash: rootHash, encoded: rootWire, partition: 'public' }],
      roots: [rootHash],
    },
  }))
  await expect(host.putContent(signHostRequest({
    to: HERE,
    logId, signer: owner, action: 'put_content', issuedAtMs: Date.now(),
    body: {
      nodes: [{ hash: brokenHash, encoded: brokenWire, partition: 'public' }],
      roots: [brokenHash],
    },
  }))).rejects.toThrow(`CONTENT_UNAVAILABLE:${'a'.repeat(64)}`)
  expect(await host.holdsContent(logId, publicNames([rootHash, brokenHash]))).toEqual({ held: [rootHash] })
})

it('takes a signed read, once more too, and refuses a corrupted one', async () => {
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner })
  const proof = bootAs(owner, logId, Date.now())
  expect((await host.boot({ logId, reader: proof })).authenticated).toBe(true)
  expect((await host.boot({ logId, reader: proof })).authenticated).toBe(true)
  const fresh = bootAs(owner, logId, Date.now())
  await expect(host.boot({ logId, reader: { ...fresh, signature: new Uint8Array(fresh.signature.length) } })).rejects.toThrow('REQUEST_SIGNATURE_INVALID')
})

it('marks internal Merkle subtrees complete so a cold CoW writer only uploads dirty branches and holdsContent checks in parallel', async () => {
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // Build a 3-level CoW Merkle tree: 16 branches × 8 leaves = 128 leaves (> CONTENT_PROBE_MIN_NODES = 64)
  const branches: string[] = []
  const allHashes: string[] = []
  for (let b = 0; b < 16; b++) {
    const leaves: string[] = []
    for (let l = 0; l < 8; l++) {
      const h = await cas.put(new TextEncoder().encode(`page-${b}-${l}`), [], 'public')
      leaves.push(h); allHashes.push(h)
    }
    const bh = await cas.put(new TextEncoder().encode(`branch-${b}`), leaves, 'public')
    branches.push(bh); allHashes.push(bh)
  }
  const root1 = await cas.put(new TextEncoder().encode('root-v1'), branches, 'public')
  allHashes.push(root1)

  const nodes = await Promise.all(allHashes.map(async hash => ({
    hash,
    encoded: (await cas.getTransferBody(hash))!.body,
    partition: 'public' as const,
  })))
  await host.putContent(signHostRequest({
    to: HERE,
    logId, signer: owner, action: 'put_content', issuedAtMs: Date.now(),
    body: { nodes, roots: [root1] },
  }))

  // All 16 internal branches (and root1) must immediately be reported held by holdsContent!
  const heldRes = await host.holdsContent(logId, publicNames([root1, ...branches]))
  expect(heldRes.held).toEqual([root1, ...branches])

  // Now simulate a COLD second writer modifying only 1 leaf inside branch 15
  const dirtyLeaf = await cas.put(new TextEncoder().encode('page-15-dirty'), [], 'public')
  const branch15Leaves = (await cas.get(branches[15]!, 'public'))!.links.slice()
  branch15Leaves[0] = dirtyLeaf
  const dirtyBranch15 = await cas.put(new TextEncoder().encode('branch-15-v2'), branch15Leaves, 'public')
  const branches2 = [...branches.slice(0, 15), dirtyBranch15]
  const root2 = await cas.put(new TextEncoder().encode('root-v2'), branches2, 'public')

  const { contentToPublish } = await import('./log-content-probe.js')
  const coldHostHolds = new Set<string>()
  const { here: toSend } = await contentToPublish(cas, [root2], coldHostHolds, async asked => (await host.holdsContent(logId, publicNames(asked))).held)
  // Must skip all 15 unchanged branches (120 leaves + 15 branch nodes = 135 nodes skipped!)
  // Only root2, dirtyBranch15, and the 8 leaves of branch 15 (10 nodes total) should be sent!
  expect(toSend.length).toBeLessThanOrEqual(10)
  expect(toSend).toContain(root2)
  expect(toSend).toContain(dirtyBranch15)
  expect(toSend).toContain(dirtyLeaf)
  for (let b = 0; b < 15; b++) expect(toSend).not.toContain(branches[b])
})

it('skips authorityRows and authority-history scans across stateless LogService instances via authorityCache and timeMs fast path', async () => {
  const { createLogAuthorityCache } = await import('./log-service.js')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const authorityCache = createLogAuthorityCache()
  const host1 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const { logId } = await createLog(host1, {
    creator: owner, creatorAccountId: 'owner',
  })
  const authPrefix = LogStoreKeys.domain(logId, 'authority') + '/e/'
  const regPrefix = LogStoreKeys.authorityRows(logId)
  const makeFact = (n: number, authorTime: number) => written(owner, { logId, domain: '/', at: authorTime, commands: [{ topic: 'os', command: 'noop', input: { n } }] })
  // Seed one fact so `service/seq` exists before measuring stateless hot-path scans.
  expect((await handIn(host1, logId, { domain: '/', ...makeFact(0, Date.now() + 5) })).ok).toBe(true)
  const scans: string[] = []
  const origIterate = store.iteratePrefix.bind(store)
  store.iteratePrefix = async function* (prefix, options) {
    scans.push(prefix)
    yield* origIterate(prefix, options)
  }
  // First stateless call populates authorityCache; submitEntries at t >= authority.timeMs skips authority history scan
  const host2 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const r1 = await handIn(host2, logId, { domain: '/', ...makeFact(1, Date.now() + 10) })
  expect(r1.ok).toBe(true)
  expect(scans.filter(p => p === authPrefix)).toEqual([])
  expect(scans.filter(p => p === regPrefix).length).toBe(1)

  // Second stateless call hits authorityCache: zero authorityRows scans AND zero authority history scans
  scans.length = 0
  const host3 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const r2 = await handIn(host3, logId, { domain: '/', ...makeFact(2, Date.now() + 20) })
  expect(r2.ok).toBe(true)
  expect(scans.filter(p => p === regPrefix)).toEqual([])
  expect(scans.filter(p => p === authPrefix)).toEqual([])
})

it('serves unsigned cold-start boot over cacheable GET and keeps signed/cursor boots on POST', async () => {
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, {
    creator: owner,
  })
  const handler = createLogServiceHandler(host)
  const seen: { method: string; url: string; cacheControl: string | null }[] = []
  const fetcher = async (input: string, init: RequestInit) => {
    const res = (await handler(new Request(input, init)))!
    seen.push({ method: init.method ?? 'GET', url: input, cacheControl: res.headers.get('cache-control') })
    return res
  }
  const client = connectLogService('http://service.test/log', { fetch: fetcher, signals: false })
  // Unsigned cold-start boot -> GET with public max-age
  const cold = await client.boot({ logId })
  expect(cold.genesis.logId).toBe(logId)
  expect(seen.at(-1)?.method).toBe('GET')
  expect(seen.at(-1)?.cacheControl).toMatch(/^public, max-age=\d+$/u)

  // Signed boot -> POST with no-store
  const signed = await client.boot({ logId, reader: bootAs(owner, logId, Date.now()) })
  expect(signed.genesis.logId).toBe(logId)
  expect(seen.at(-1)?.method).toBe('POST')
  expect(seen.at(-1)?.cacheControl).toBe('no-store')

  // Cursor boot -> POST with no-store
  const resuming = await client.boot({ logId, cursors: { '/': cold.cursors?.['/'] ?? '' } })
  expect(resuming.genesis.logId).toBe(logId)
  expect(seen.at(-1)?.method).toBe('POST')

  // Direct GET with a reader or cursors is refused with 400
  const badSigned = (await handler(new Request(`http://service.test/log/boot?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encodeLogWire([{ logId, reader: {} }]))}`)))!
  expect(badSigned.status).toBe(400)
  const badCursor = (await handler(new Request(`http://service.test/log/boot?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encodeLogWire([{ logId, cursors: { '/': '1' } }]))}`)))!
  expect(badCursor.status).toBe(400)
})

it('reads shared content before the log\'s own store in LogService.getContent', async () => {
  const { contentOfLog } = await import('./log-service.js')
  const parentStore = new MemoryBytesStore()
  const parentHost = new LogService({ origins: [HERE], identity: createLogIdentity(), store: parentStore })
  const owner = createLogIdentity()
  const parent = await createLog(parentHost, { creator: owner })
  const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const leafHash = await localCas.put(new TextEncoder().encode('shared-leaf'), [], 'public')
  const rootHash = await localCas.put(new TextEncoder().encode('shared-root'), [leafHash], 'public')
  const sub = await localCas.collectSubgraph([rootHash], { allowedPartition: 'public' })
  await parentHost.putContent(signHostRequest({
    to: HERE,
    logId: parent.logId,
    action: 'put_content',
    body: {
      nodes: sub.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })),
      roots: [rootHash],
    },
    issuedAtMs: Date.now(),
    signer: owner,
  }))
  const childStore = new MemoryBytesStore()
  let childCasGets = 0
  const origGet = childStore.get.bind(childStore)
  childStore.get = async k => { childCasGets++; return origGet(k) }
  const childHost = new LogService({
    identity: createLogIdentity(),
    store: childStore,
    content: [contentOfLog({ logId: parent.logId, store: parentStore })],
  })
  const child = await createLog(childHost, { creator: owner })
  childCasGets = 0
  const got = await childHost.getContent(child.logId, [rootHash], { closure: true })
  expect(got.absent).toEqual([])
  expect(got.nodes.map(n => n.hash).sort()).toEqual([leafHash, rootHash].sort())
  expect(childCasGets).toBe(0)
})

it('a cached unsigned boot cannot backdate the next signed boot proof', async () => {
  const identity = createLogIdentity()
  const host = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: identity })
  const cached = await host.boot({ logId: genesis.logId })
  const boot = vi.spyOn(host, 'boot').mockResolvedValueOnce({ ...cached, nowMs: Date.now() - 290_000 })
  const session = new LogSession({ logId: genesis.logId, identity, host, genesis })
  try {
    await session.bootFromHost({ authenticated: false })
    await session.bootFromHost()
    expect(boot).toHaveBeenCalledTimes(2)
    expect(boot.mock.calls[1]![0].reader!.issuedAtMs).toBeGreaterThan(Date.now() - 30_000)
  } finally { await session.close() }
})

it('GET /getBlob streams single-leaf and multi-chunk blob-dag payloads with immutable headers and verifies continuation streams', async () => {
  const { putBlobDag, CAS_BLOB_CHUNK_BYTES } = await import('@chronolog/records')
  const {
    clearWarmContinuationInstances,
    compileWasmContinuation,
    putWasmContinuationProgram,
    warmWasiContinuationProgramFromStream,
  } = await import('@chronolog/materializer')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const service = host.service
  const genesis = await createLog(service, { creator: owner })
  const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // 1. Single-leaf payload
  const leafPayload = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
  const leafHash = await localCas.put(leafPayload, [], 'public')

  // 2. Multi-chunk blob-dag (> 2 chunks)
  const bigPayload = new Uint8Array(CAS_BLOB_CHUNK_BYTES * 2 + 12345)
  for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 31 + 7) & 0xff
  const bigBlob = await putBlobDag(localCas, bigPayload, 'public')

  // 3. Real continuation program manifest + module blob
  // Minimal valid Wasm module exporting `(func (export "main") (result i32) (i32.const 42))`
  const minimalWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x08, 0x01, 0x04, 0x6d, 0x61, 0x69, 0x6e, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
  ])
  const prog = await compileWasmContinuation(minimalWasm, {
    maxMemoryBytes: 65536,
    stackMemoryBytes: 65536,
    polls: 'io+fuel',
    allowWasi: false,
    residency: true,
  })
  const progRef = await putWasmContinuationProgram(localCas, prog, 'public')
  const progHash = progRef.slice('cas:sha256-'.length)

  const roots = [leafHash, bigBlob.hash, progHash]
  const sub = await localCas.collectSubgraph(roots, { allowedPartition: 'public' })
  await service.putContent(signHostRequest({
    to: HERE,
    logId: genesis.logId,
    action: 'put_content',
    body: {
      nodes: sub.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })),
      roots,
    },
    issuedAtMs: Date.now(),
    signer: owner,
  }))

  const handler = createLogServiceHandler(host)
  const client = connectLogService('http://service.test/log', {
    fetch: async (input, init) => (await handler(new Request(input, init)))!,
  })

  // Leaf GET /getBlob
  const leafRes = await client.fetchBlob!(genesis.logId, leafHash as PublicName, { mediaType: 'wasm' })
  expect(leafRes).not.toBeNull()
  expect(leafRes!.headers.get('content-type')).toContain('application/wasm')
  expect(leafRes!.headers.get('cache-control')).toContain('immutable')
  expect(leafRes!.headers.get('content-length')).toBe(String(leafPayload.byteLength))
  expect(new Uint8Array(await leafRes!.arrayBuffer())).toEqual(leafPayload)

  // Multi-chunk blob-dag GET /getBlob
  const bigRes = await client.fetchBlob!(genesis.logId, bigBlob.hash as PublicName)
  expect(bigRes).not.toBeNull()
  expect(bigRes!.headers.get('content-length')).toBe(String(bigPayload.byteLength))
  expect(new Uint8Array(await bigRes!.arrayBuffer())).toEqual(bigPayload)

  // Missing blob returns null cleanly
  expect(await client.fetchBlob!(genesis.logId, 'f'.repeat(64) as PublicName)).toBeNull()

  // warmWasiContinuationProgramFromStream: valid stream compiles & verifies
  clearWarmContinuationInstances()
  const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const manifestNode = (await localCas.get(progHash, 'public'))!
  await coldCas.put(manifestNode.bytes, manifestNode.links, 'public')
  const warmed = await warmWasiContinuationProgramFromStream(
    coldCas,
    progRef,
    (rootHash, opts) => client.fetchBlob!(genesis.logId, rootHash as PublicName, opts),
    'public',
  )
  expect(warmed).not.toBeNull()
  expect(warmed!.moduleHash).toBe(prog.moduleHash)
  expect(warmed!.module).toBeInstanceOf(WebAssembly.Module)

  // Tampered stream must reject with CAS_HASH_MISMATCH
  clearWarmContinuationInstances()
  const coldCas2 = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await coldCas2.put(manifestNode.bytes, manifestNode.links, 'public')
  await expect(warmWasiContinuationProgramFromStream(
    coldCas2,
    progRef,
    async () => {
      const bad = prog.bytes.slice()
      bad[bad.length - 1]! ^= 0xff
      return new Response(bad, { headers: { 'content-type': 'application/wasm' } })
    },
    'public',
  )).rejects.toThrow('CAS_HASH_MISMATCH')
  clearWarmContinuationInstances()
})

it('GET /getBlob streams multi-level MerklePageFile images and warmMerkleMemoryFromStream verifies Merkle root, CoW commits, and tamper rejection', async () => {
  const { MERKLE_PAGE_SIZE, MerklePageFile } = await import('@chronolog/records')
  const { clearWarmContinuationInstances, warmMerkleMemoryFromStream } = await import('@chronolog/materializer')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const service = host.service
  const genesis = await createLog(service, { creator: owner })
  const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // Build a depth-2 sparse+dense MerklePageFile (> 64 pages, zero holes, duplicate page, partial tail)
  const pf = new MerklePageFile({
    dbRoot: null,
    cas: localCas,
    partition: 'public',
    onMissingCas: h => { throw new Error(`MISSING:${h}`) },
  })
  const pageA = new Uint8Array(MERKLE_PAGE_SIZE)
  for (let i = 0; i < pageA.length; i++) pageA[i] = (i * 29 + 11) & 0xff
  const pageB = new Uint8Array(MERKLE_PAGE_SIZE).fill(0x7c)
  pf.writeFrom(0, pageA)
  pf.writeFrom(2 * MERKLE_PAGE_SIZE, pageB)
  pf.writeFrom(65 * MERKLE_PAGE_SIZE, pageA) // duplicate leaf in 2nd subtree
  pf.writeFrom(140 * MERKLE_PAGE_SIZE, new Uint8Array([9, 8, 7, 6, 5, 4, 3])) // non-page-aligned tail
  const memRoot = pf.commit()
  const expectedImage = pf.readRange(0, pf.byteLength)

  const sub = await localCas.collectSubgraph([memRoot], { allowedPartition: 'public' })
  await service.putContent(signHostRequest({
    to: HERE,
    logId: genesis.logId,
    action: 'put_content',
    body: {
      nodes: sub.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })),
      roots: [memRoot],
    },
    issuedAtMs: Date.now(),
    signer: owner,
  }))

  const handler = createLogServiceHandler(host)
  const client = connectLogService('http://service.test/log', {
    fetch: async (input, init) => (await handler(new Request(input, init)))!,
  })

  // Raw GET /getBlob streams exact flat byte image with Content-Length + immutable Cache-Control
  const rawRes = await client.fetchBlob!(genesis.logId, memRoot as PublicName, { mediaType: 'octet-stream' })
  expect(rawRes).not.toBeNull()
  expect(rawRes!.headers.get('content-type')).toContain('application/octet-stream')
  expect(rawRes!.headers.get('cache-control')).toContain('immutable')
  expect(rawRes!.headers.get('content-length')).toBe(String(expectedImage.byteLength))
  expect(new Uint8Array(await rawRes!.arrayBuffer())).toEqual(expectedImage)

  // warmMerkleMemoryFromStream verifies Merkle root, stores ONLY structure nodes, and reports allHashes to onHostHolds
  clearWarmContinuationInstances()
  const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hostHolds = new Set<string>()
  const warmed = await warmMerkleMemoryFromStream(
    coldCas,
    `cas:sha256-${memRoot}`,
    expectedImage.byteLength,
    (rootHash, opts) => client.fetchBlob!(genesis.logId, rootHash as PublicName, opts),
    'public',
    { onHostHolds: hashes => { for (const h of hashes) hostHolds.add(h) } },
  )
  expect(warmed).not.toBeNull()
  expect(warmed!.rootHash).toBe(memRoot)
  expect(warmed!.bytes).toEqual(expectedImage)
  expect(warmed!.leafPages.length).toBe(3) // 3 distinct non-zero leaves (pageA, pageB, partial tail)
  expect(hostHolds.has(memRoot)).toBe(true)
  expect(hostHolds.size).toBe(sub.length)
  // Root manifest is in coldCas, while unchanged leaf nodes were NOT bloated into coldCas
  expect(await coldCas.get(memRoot, 'public')).not.toBeNull()
  expect(await coldCas.get(warmed!.leafPages[0]![0], 'public')).toBeNull()

  // CoW commit on coldCas (seeded only with structure nodes) matches localCas bit-for-bit
  const dirty = new Uint8Array(MERKLE_PAGE_SIZE).fill(0xab)
  const refPf = new MerklePageFile({ dbRoot: memRoot, cas: localCas, partition: 'public', onMissingCas: h => { throw new Error(`MISSING:${h}`) } })
  refPf.writeFrom(1 * MERKLE_PAGE_SIZE, dirty)
  const expectedNext = refPf.commit()

  const coldPf = new MerklePageFile({ dbRoot: memRoot, cas: coldCas, partition: 'public', onMissingCas: h => { throw new Error(`MISSING:${h}`) } })
  coldPf.writeFrom(1 * MERKLE_PAGE_SIZE, dirty)
  expect(coldPf.commit()).toBe(expectedNext)

  // Tampered stream rejects with CAS_HASH_MISMATCH
  clearWarmContinuationInstances()
  const coldCas2 = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await expect(warmMerkleMemoryFromStream(
    coldCas2,
    memRoot,
    expectedImage.byteLength,
    async () => {
      const bad = expectedImage.slice()
      bad[65 * MERKLE_PAGE_SIZE + 17]! ^= 0x01
      return new Response(bad, { headers: { 'content-type': 'application/octet-stream' } })
    },
    'public',
  )).rejects.toThrow('CAS_HASH_MISMATCH')

  // Missing blob returns null cleanly (enabling chunked fallback)
  clearWarmContinuationInstances()
  expect(await warmMerkleMemoryFromStream(
    coldCas2,
    memRoot,
    expectedImage.byteLength,
    async () => null,
    'public',
  )).toBeNull()
  clearWarmContinuationInstances()
})

it('GET /getBlob?...&t=pack streams verified arbitrary CAS subgraphs and LogSession.fetchContent uses it automatically with clean fallback', async () => {
  const {
    decodeTreeNode,
    encodeTreeNode,
    putBlobDag,
    readBlobDag,
    streamDecodeCasPack,
  } = await import('@chronolog/records')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const service = host.service
  const genesis = await createLog(service, { creator: owner })
  const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // Build a realistic chronolog-tree/v1 package with 12 files including a multi-chunk blob-dag
  const entries: Record<string, string> = {}
  const expectedFiles = new Map<string, Uint8Array>()
  for (let i = 0; i < 12; i++) {
    const bytes = new Uint8Array(i === 0 ? 300_000 : 12_000)
    for (let j = 0; j < bytes.length; j++) bytes[j] = ((i + 1) * 37 + j * 13) & 0xff
    const blob = await putBlobDag(localCas, bytes, 'public')
    entries[`pkg/mod_${i}.py`] = `cas:sha256-${blob.hash}`
    expectedFiles.set(`pkg/mod_${i}.py`, bytes)
  }
  const encodedTree = encodeTreeNode({ format: 'chronolog-tree/v1', entries })
  const treeRoot = await localCas.put(encodedTree.bytes, encodedTree.links, 'public')
  const firstFileHash = entries['pkg/mod_0.py']!.slice('cas:sha256-'.length)

  const sub = await localCas.collectSubgraph([treeRoot], { allowedPartition: 'public' })
  await service.putContent(signHostRequest({
    to: HERE,
    logId: genesis.logId,
    action: 'put_content',
    body: {
      nodes: sub.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })),
      roots: [treeRoot],
    },
    issuedAtMs: Date.now(),
    signer: owner,
  }))

  let getBlobCalls = 0
  let getContentCalls = 0
  const handler = createLogServiceHandler(host)
  const trackedClient = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => {
      const u = new URL(input)
      if (u.pathname.endsWith('/getBlob')) getBlobCalls++
      else if (u.pathname.endsWith('/getContent')) getContentCalls++
      return (await handler(new Request(input, init)))!
    },
  })

  // PACK_PARTIAL stops cleanly at maxStreamPackBytes and yields exact remaining frontier
  const cappedHandler = createLogServiceHandler(host, { maxStreamPackBytes: 25_000 })
  const cappedClient = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => (await cappedHandler(new Request(input, init)))!,
  })
  const partialRes = await cappedClient.fetchBlob!(genesis.logId, treeRoot as PublicName, { mediaType: 'pack' })
  expect(partialRes).not.toBeNull()
  const partialDecoded = await streamDecodeCasPack(partialRes!.body!, {
    rootHash: treeRoot,
    maxBytes: 64 * 1024 * 1024,
    maxNodes: 32_768,
    maxNodeBytes: 8 * 1024 * 1024,
    onBatch: async () => {},
  })
  expect(partialDecoded.complete).toBe(false)
  expect(partialDecoded.nodeCount).toBeGreaterThanOrEqual(1)
  expect(partialDecoded.nodeCount).toBeLessThan(sub.length)
  expect(partialDecoded.frontier.length).toBeGreaterThan(0)

  // Automatic LogSession.fetchContent pack fast-path on pre-indexed cold tree (`[fileHash, treeRoot]`)
  const reader = await LogApplicationSession.open({
    genesis,
    identity: createLogIdentity(),
    host: trackedClient,
    store: new MemoryBytesStore(),
    syncIntervalMs: 0,
    prefetch: false,
  })
  try {
    // Step 3a: Fetch only the tree manifest alone (as PackageMounts.#unheldLibraries does)
    await reader.session.fetchContent([treeRoot], undefined, { links: false })
    getBlobCalls = 0
    getContentCalls = 0

    // Step 3b: Fault on `[firstFileHash, treeRoot]` -> should fire 1 GET /getBlob?...&t=pack and 0 getContent calls!
    const fetchedCount = await reader.session.fetchContent([firstFileHash, treeRoot])
    expect(getBlobCalls).toBe(1)
    expect(getContentCalls).toBe(0)
    expect(fetchedCount).toBe(sub.length - 1) // treeRoot was already in CAS

    // Verify every file is intact in reader.cas
    const treeNode = await reader.cas.get(treeRoot, 'public')
    expect(treeNode).not.toBeNull()
    const readTree = decodeTreeNode(treeNode!.bytes)
    expect(Object.keys(readTree.entries).length).toBe(12)
    for (const [path, expectedBytes] of expectedFiles) {
      const ref = readTree.entries[path]!
      const got = await readBlobDag(reader.cas, ref.slice('cas:sha256-'.length), 'public')
      expect(got).toEqual(expectedBytes)
    }

    // Step 3c: what is known to be here whole asks nobody again
    getBlobCalls = 0
    getContentCalls = 0
    expect(await reader.session.fetchContent([treeRoot])).toBe(0)
    expect(getBlobCalls).toBe(0)
    expect(getContentCalls).toBe(0)
  } finally {
    await reader.close()
  }

  // Clean fallback to getContent when GET /getBlob returns 500
  const failingBlobClient = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => {
      if (new URL(input).pathname.endsWith('/getBlob')) return new Response('unavailable', { status: 500 })
      return (await handler(new Request(input, init)))!
    },
  })
  const fallbackReader = await LogApplicationSession.open({
    genesis,
    identity: createLogIdentity(),
    host: failingBlobClient,
    store: new MemoryBytesStore(),
    syncIntervalMs: 0,
    prefetch: false,
  })
  try {
    await fallbackReader.session.fetchContent([treeRoot], undefined, { links: false })
    await fallbackReader.session.fetchContent([firstFileHash, treeRoot])
    const got0 = await readBlobDag(fallbackReader.cas, firstFileHash, 'public')
    expect(got0).toEqual(expectedFiles.get('pkg/mod_0.py'))
  } finally {
    await fallbackReader.close()
  }
})

it('several graphs come as packs side by side, each node as the host stores it, nobody compresses one again, and the next page reads none of them again', async () => {
  const { isCompressedCasBody } = await import('@chronolog/records')
  const owner = createLogIdentity(), store = new MemoryBytesStore(), host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const genesis = await createLog(host.service, { creator: owner }), from = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const roots: string[] = [], pages: string[] = []
  for (let root = 0; root < 4; root++) {
    const links: string[] = []
    for (let i = root * 80; i < root * 80 + 80; i++) links.push(await from.put(new Uint8Array(4096).fill(1 + i % 255, 0, 3000 + i), [], 'public'))
    pages.push(...links)
    roots.push(await from.put(new TextEncoder().encode(`root ${root}`), links, 'public'))
  }
  for (const root of roots) {
    const nodes = await from.collectSubgraph([root], { allowedPartition: 'public', compression: 'deflate-raw' })
    await host.service.putContent(signHostRequest({
      to: HERE, logId: genesis.logId, action: 'put_content', issuedAtMs: Date.now(), signer: owner,
      body: { nodes: nodes.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })), roots: [root] },
    }))
  }
  const handler = createLogServiceHandler(host)
  let under = 0, most = 0, packs = 0, others = 0
  const client = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => {
      const { pathname } = new URL(input)
      if (pathname.endsWith('/getContent')) others += 1
      if (!pathname.endsWith('/getBlob')) return (await handler(new Request(input, init)))!
      packs += 1
      most = Math.max(most, under += 1)
      const answer = (await handler(new Request(input, init)))!, bytes = await answer.arrayBuffer()
      await new Promise(done => setTimeout(done, 20))
      under -= 1
      return new Response(bytes, { headers: answer.headers })
    },
  })
  const readerStore = new MemoryBytesStore(), identity = createLogIdentity()
  const open = () => LogApplicationSession.open({ genesis, identity, host: client, store: readerStore, syncIntervalMs: 0, prefetch: false })
  const reader = await open()
  try {
    await reader.session.fetchContent(roots, undefined, { links: false })
    ;[under, most, packs, others] = [0, 0, 0, 0]
    resetPerfCounters()
    expect(await reader.session.fetchContent(roots)).toBe(pages.length)
    expect([packs, others, most]).toEqual([4, 0, 3])
    expect(perfCounters()['cas.deflate'] ?? 0).toBe(0)
    const held = await Promise.all(pages.map(hash => readerStore.get(`cas/pub/${hash}`)))
    expect(held.every(body => body !== null && isCompressedCasBody(body))).toBe(true)
  } finally { await reader.close() }
  // The next page of this device: it knows that they are here
  const next = await open(), read: string[] = [], get = readerStore.get.bind(readerStore)
  readerStore.get = key => { if (key.startsWith('cas/pub/')) read.push(key); return get(key) }
  try {
    expect(await next.session.fetchContent(roots)).toBe(0)
    expect(read).toEqual([])
    // Somebody deletes one page: then it looks again, and brings what is missing
    readerStore.get = get
    const other = new ContentAddressedStore({ store: readerStore })
    expect(await other.deleteNodes([pages[5]!], 'public')).toBe(1)
  } finally { await next.close() }
  const last = await open()
  try { expect(await last.session.fetchContent(roots)).toBe(1) } finally { await last.close() }
})

it('GET /getBlob gives no file while a multi-node root is incomplete, a pack what is here, and publishContent uploads children before parents', async () => {
  const { putBlobDag, CAS_BLOB_CHUNK_BYTES, CAS_PACK_MAGIC, streamDecodeCasPack } = await import('@chronolog/records')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const service = host.service
  const genesis = await createLog(service, { creator: owner })
  const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  const bigPayload = new Uint8Array(CAS_BLOB_CHUNK_BYTES * 2 + 4096)
  for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 19 + 3) & 0xff
  const bigBlob = await putBlobDag(localCas, bigPayload, 'public')
  const rootRaw = (await localCas.getRaw(bigBlob.hash, 'public'))!

  // 1. Simulate a loose root landing before its children (e.g. an older uploader or interrupted upload).
  await service.putContent(signHostRequest({
    to: HERE,
    logId: genesis.logId,
    action: 'put_content',
    body: { nodes: [{ hash: bigBlob.hash, encoded: rootRaw, partition: 'public' }], roots: [] },
    issuedAtMs: Date.now(),
    signer: owner,
  }))
  const handler = createLogServiceHandler(host)
  const client = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => (await handler(new Request(input, init)))!,
  })
  expect(await client.fetchBlob!(genesis.logId, bigBlob.hash as PublicName)).toBeNull()
  // A pack brings what is here and says that it isn't all. Nobody keeps that answer
  const some = (await client.fetchBlob!(genesis.logId, bigBlob.hash as PublicName, { mediaType: 'pack' }))!
  expect(some.headers.get('cache-control')).toBe('no-store')
  // Its nodes are compressed one by one, so it isn't compressed again, whoever asks for that
  const zipped = (await client.fetchBlob!(genesis.logId, bigBlob.hash as PublicName, { mediaType: 'pack', encoding: 'gzip' }))!
  expect([...new Uint8Array(await zipped.arrayBuffer()).slice(0, CAS_PACK_MAGIC.length)]).toEqual([...CAS_PACK_MAGIC])
  const links = (await localCas.get(bigBlob.hash, 'public'))!.links
  expect(await streamDecodeCasPack(some.body!, { rootHash: bigBlob.hash, maxBytes: 1 << 24, maxNodes: 100, maxNodeBytes: 1 << 21, onBatch: async () => {} }))
    .toMatchObject({ complete: false, allHashes: [bigBlob.hash], frontier: links })

  // 2. publishContent uploads children before parents so a root never lands ahead of its subtree.
  const uploaded: string[] = []
  const trackedHost = new Proxy(service, {
    get(target, prop) {
      if (prop === 'putContent') {
        return async (req: Parameters<LogServiceApi['putContent']>[0]) => {
          for (const node of req.body.nodes) uploaded.push(node.hash)
          return target.putContent(req)
        }
      }
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
    },
  })
  const app = await LogApplicationSession.open({
    genesis,
    identity: owner,
    host: trackedHost,
    store: new MemoryBytesStore(),
    cas: localCas,
    syncIntervalMs: 0,
    prefetch: false,
  })
  try {
    await app.session.publishContent([bigBlob.hash])
  } finally {
    await app.close()
  }
  expect(uploaded.at(-1)).toBe(bigBlob.hash)

  // 3. Once whole on the host, GET /getBlob streams the complete payload.
  const ready = await client.fetchBlob!(genesis.logId, bigBlob.hash as PublicName)
  expect(ready).not.toBeNull()
  expect(new Uint8Array(await ready!.arrayBuffer())).toEqual(bigPayload)
})

it('content still on its way to the service comes in one pack to who asks for it, and what isn\'t there yet is asked for by itself', async () => {
  const owner = createLogIdentity(), host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host.service, { creator: owner }), local = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const tree = async (name: string) => {
    const pages: string[] = [], tops: string[] = []
    for (let i = 0; i < 1_000; i++) pages.push(await local.put(utf8(`${name} page ${i} `.repeat(40)), [], 'public'))
    for (let i = 0; i < 10; i++) tops.push(await local.put(utf8(`${name} ${i}`), pages.slice(100 * i, 100 * i + 100), 'public'))
    const root = await local.put(utf8(name), tops, 'public')
    return { root, all: [...pages, ...tops, root] }
  }
  // All nodes are there, and the last request, which names the root, isn't
  const send = async (hashes: readonly string[]) => {
    const nodes = await Promise.all(hashes.map(async hash => ({ hash, encoded: (await local.getRaw(hash, 'public'))!, partition: 'public' as const })))
    await host.service.putContent(signHostRequest({ to: HERE, logId: genesis.logId, action: 'put_content', body: { nodes, roots: [] }, issuedAtMs: Date.now(), signer: owner }))
  }
  const handler = createLogServiceHandler(host), asked: string[] = []
  const reader = await LogApplicationSession.open({ genesis, identity: owner, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false,
    host: connectLogService('http://service.test/log', { signals: false, fetch: async (input, init) => {
      const name = new URL(String(input)).pathname.split('/').at(-1)!
      if (name === 'getBlob' || name === 'getContent') asked.push(name)
      return (await handler(new Request(input, init)))!
    } }) })
  try {
    const first = await tree('first')
    await send(first.all)
    expect((await host.service.holdsContent(genesis.logId, [first.root])).held).toEqual([])
    // As a run's image: its top is here with the state that names it
    await reader.session.fetchContent([first.root], undefined, { links: false })
    asked.length = 0
    expect(await reader.session.fetchContent([first.root])).toBe(first.all.length - 1)
    expect(asked).toEqual(['getBlob'])
    expect((await reader.cas.getMany(first.all, 'public')).filter(node => node === null)).toEqual([])
    // Of the second one page hasn't come yet: the rest comes in the pack, and only the page is asked for again
    const second = await tree('second'), [late, ...there] = second.all
    await send(there)
    await reader.session.fetchContent([second.root], undefined, { links: false })
    asked.length = 0
    await expect(reader.session.fetchContent([second.root])).rejects.toThrow('CONTENT_MISSING')
    expect(asked.filter(name => name === 'getBlob')).toHaveLength(1)
    expect((await reader.cas.getMany(there, 'public')).filter(node => node === null)).toEqual([])
    await send([late!])
    asked.length = 0
    expect(await reader.session.fetchContent([second.root])).toBe(1)
  } finally { await reader.close() }
})
