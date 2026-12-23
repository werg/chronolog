import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { computeCasHash, ContentAddressedStore, DEFAULT_CAS_MAX_CHUNK_BYTES, encodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { decodeKernelCbor, encodeKernelCbor, signFact, type DomainProgram, computeFactId } from '@chronolog/kernel'
import { bytesToHex, perfCounters, utf8 } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { signalKeyId, signalRecipientDigest, signLogSignalFrame } from './log-signal-frame.js'
import { admitAs, createAuthorityFact } from './datalog-authority.js'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { decodeRecord, encodeRecord, LogStoreKeys } from './log-session-storage.js'
import {
  LogSession,
  LogService,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  publishExportedView,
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
  encodeCompactContentQuery,
  decodeLogWire,
  encodeLogWire,
  openLogServiceHost,
  publishCheckpointClaim,
  signHostRequest,
  type LogServiceHost,
} from './log-service.js'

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
const bootAs = (signer: ReturnType<typeof createLogIdentity>, logId: string, issuedAtMs: number) => signHostRequest({ to: HERE, action: 'boot', logId, body: null, issuedAtMs, signer })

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
    const session = new LogSession({ logId: genesis.logId, identity: owner, host: client, domains: genesis.domains })
    await session.bootFromHost()
    const first = createLogIdentity().publicKeyHex
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: first, role: 'writer' })
    const second = createLogIdentity().publicKeyHex
    transport.requests.length = 0
    expect(await session.submitAuthority(admitAs(second, 'reader'))).toMatchObject({ ok: true })
    expect(transport.requests).toEqual(['/log/submitAuthorityFact'])
    const grants = session.authority!.grants(Number.MAX_SAFE_INTEGER)
    expect(grants[first]).toContain('write')
    expect(grants[second]).toContain('read')
    await session.close()
  })

  it('returns the accepted authority receipt if the optional pull cursor is malformed', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    const fact = createAuthorityFact({ logId, author: owner, authorTimeMs: Date.now(),
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader') })
    const answer = await host.submitAuthorityFact(logId, fact, { catchUp: null as never })
    expect(answer).toMatchObject({ ok: true })
    expect(answer).not.toHaveProperty('authorityPage')
    expect(await host.submitAuthorityFact(logId, fact)).toMatchObject({ ok: false, code: 'DUPLICATE_FACT' })
  })

  it('round-trips bytes, maps, sets, bigints and undefined on the wire', () => {
    const value = { b: new Uint8Array([0, 255, 7]), m: new Map([['k', 1n]]), s: new Set(['x']), u: [undefined, null], n: -3.5 }
    const back = decodeLogWire(encodeLogWire(value)) as typeof value
    expect(back.b).toEqual(value.b)
    expect(back.m.get('k')).toBe(1n)
    expect(back.s.has('x')).toBe(true)
    expect(back.u).toEqual([undefined, null])
    expect(back.n).toBe(-3.5)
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
    const checks = () => { const c = perfCounters(); return (c['mldsa65.verify:chronolog/fact/v1'] ?? 0) + (c['mldsa65.memo:chronolog/fact/v1'] ?? 0) }
    const authorityFacts = async () => Object.values((await host.boot({ logId })).deltaEntries).flat().filter(e => e.publicFact !== undefined).length
    const held = await authorityFacts()
    clearMLDSA65Memo()
    const before = checks()
    const late = createLogIdentity().publicKeyHex
    await admitPrincipal(host, logId, { admitter: owner, principalHex: late, role: 'writer' })
    // The new admission is checked once; the seven facts already held are folded on their stored word
    expect(checks() - before).toBe(1)
    expect(await authorityFacts()).toBe(held + 1)
    // A fact dated inside the history folds the held ones again, still on their stored word
    const inside = createAuthorityFact({ logId, author: owner, authorTimeMs: early + 1, assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
    const insideBefore = checks()
    expect(await host.submitAuthorityFact(logId, inside)).toMatchObject({ ok: true })
    expect(checks() - insideBefore).toBe(1)
    expect(await authorityFacts()).toBe(held + 2)
    // A forged admission is still checked, and refused
    const genuine = createAuthorityFact({ logId, author: owner, authorTimeMs: Date.now(), assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
    const signature = genuine.signature.slice(); signature[100]! ^= 1
    const sent = checks()
    expect(await host.submitAuthorityFact(logId, { ...genuine, signature })).toMatchObject({ ok: false, code: 'AUTHORITY_INVALID_SIGNATURE' })
    expect(checks() - sent).toBe(1)
    expect(await authorityFacts()).toBe(held + 2)
  })

  it('folds a stored authority fact only under the id it is stored at: a corrupted record admits no one', async () => {
    const store = new MemoryBytesStore(), identity = createLogIdentity()
    const first = openLogServiceHost({ origins: [HERE], identity, store })
    const owner = createLogIdentity(), corrupted = createLogIdentity(), intact = createLogIdentity()
    const { logId } = await createLog(first, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    await admitPrincipal(first, logId, { admitter: owner, principalHex: corrupted.publicKeyHex, role: 'writer' })
    // The admission's record is altered in storage (one signature byte): it no longer hashes to its id
    const prefix = `${LogStoreKeys.domain(logId, 'authority')}/e/`
    const records: { key: string, value: Uint8Array }[] = []
    for await (const e of store.iteratePrefix(prefix)) records.push(e)
    const last = records.sort((a, b) => a.key < b.key ? -1 : 1).at(-1)!
    const entry = decodeRecord<{ publicFact: { signature: Uint8Array } }>(last.value)
    entry.publicFact.signature[200]! ^= 1
    await store.put(last.key, encodeRecord(entry))
    // A service opened over the store folds the stored facts (a running one extends the fold it
    // holds for a fact at the tip, so it reads none of them back)
    const host = openLogServiceHost({ origins: [HERE], identity, store })
    await admitPrincipal(host, logId, { admitter: owner, principalHex: intact.publicKeyHex, role: 'writer' })
    const write = (author: LogPrincipalIdentity) => host.submitEntries(logId, { domain: 'feed', items: [{ publicFact: signFact(
      { v: 1, author: author.publicKey, authorTime: Date.now(), target: { kind: 'log', logId }, label: 'public', parts: [{ kind: 'command', topic: 'feed', command: 'add', input: {} }] },
      author.signingSeed,
    ) }] })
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
    const reader = signHostRequest({ to: HERE, action: 'pull', logId, signer: owner, issuedAtMs: Date.now(), body: { domain: 'authority' } })
    expect((await client.pullAfter(logId,'authority','')).entries).toEqual([])
    expect((await client.pullAfter(logId,'authority','',{reader})).entries).toEqual([])
    expect(requests.map(r => r.method)).toEqual(['GET', 'POST'])
    expect(requests.map(r => r.cache)).toEqual(['no-store', 'no-store'])
  })

  it('answers content in CBOR on compact GET only, refuses POST (405) and non-CBOR Accept (406)', async () => {
    const bytes = new Uint8Array(4096).fill(255)
    const hash = computeCasHash(bytes)
    const result = { nodes: [{ hash, encoded: encodeCasNode(bytes), partition: 'public' }], absent: [] }
    const call = vi.fn(async () => result)
    const handler = createLogServiceHandler({ call })
    const base = 'http://service.test/log'
    const url = spoken(`${base}/getContent?${encodeCompactContentQuery('log', [hash])}`)
    // POST /getContent is refused with 405
    const postRefused = (await handler(new Request(spoken(`${base}/getContent`), { method: 'POST', headers: { accept: 'application/cbor' }, body: encodeLogWire(['log', [hash]]) })))!
    expect(postRefused.status).toBe(405)
    // A JSON-only GET request (no Accept, or JSON alone) is refused with 406 before any work
    for (const init of [{}, { headers: { accept: 'application/json' } }]) {
      const refused = (await handler(new Request(url, init)))!
      expect(refused.status).toBe(406)
      expect((decodeLogWire(await refused.text()) as { error: string }).error).toMatch(/^LOG_CONTENT_CBOR_REQUIRED:/u)
    }
    expect(call).not.toHaveBeenCalled()
    const text = encodeLogWire({ result })
    const client = connectLogService(base, { fetch: async (input, init) => {
      const request = new Request(input, init)
      expect(request.method).toBe('GET')
      expect(init?.cache).toBe('default')
      expect(request.headers.get('accept')).toBe('application/cbor')
      const response = (await handler(request))!
      expect(response.headers.get('content-type')).toBe('application/cbor')
      expect(response.headers.get('vary')).toBe('Accept')
      expect(response.headers.get('cache-control')).toBe('public, max-age=31536000, immutable')
      const binary = new Uint8Array(await response.clone().arrayBuffer())
      expect(binary.byteLength).toBeLessThan(text.length)
      expect(decodeKernelCbor(binary)).toEqual(decodeLogWire(text))
      return response
    } })
    const got = await client.getContent('log', [hash])
    expect(got.nodes[0]!.encoded).toBeInstanceOf(Uint8Array)
    expect(got).toEqual(result)
  })

  it('serves immutable compact content GETs without caching absent, empty or malformed answers', async () => {
    const hash = computeCasHash(new Uint8Array([42]))
    const node = { hash, encoded: encodeCasNode(new Uint8Array([42])), partition: 'public' }
    const call = vi.fn(async (_method: string, args: readonly unknown[]) => {
      const hashes = args[1] as string[]
      return { nodes: hashes.includes(hash) ? [node] : [], absent: hashes.filter(h => h !== hash) }
    })
    const handler = createLogServiceHandler({ call })
    const getQuery = async (query: string) => (await handler(new Request(`https://host/log/getContent?protocol=${CHRONOLOG_PROTOCOL}&${query}`, { headers: { accept: 'application/cbor' } })))!
    const options = { encodings: ['deflate-raw'] }
    const ok = await getQuery(encodeCompactContentQuery('log', [hash], options))
    expect(call).toHaveBeenCalledWith('getContent', ['log', [hash], options])
    expect(ok.headers.get('cache-control')).toBe('public, max-age=31536000, immutable')
    expect(decodeKernelCbor(new Uint8Array(await ok.arrayBuffer()))).toEqual({ result: { nodes: [node], absent: [] } })
    for (const hashes of [[hash, 'f'.repeat(64)], []]) {
      const response = await getQuery(encodeCompactContentQuery('log', hashes))
      expect(response.status).toBe(200)
      expect(response.headers.get('cache-control')).toBe('no-store')
    }
    call.mockClear()
    for (const bad of ['', 'h=abc', 'l=&h=abc', 'l=log&a=1', 'l=log&c=2', 'l=log&unknown=1']) {
      const refused = await getQuery(bad)
      expect(refused.status).toBe(400)
      expect(refused.headers.get('cache-control')).toBe('no-store')
    }
    expect(call).not.toHaveBeenCalled()
  })

  it('always uses compact GET for getContent and auto-chunks >64 hashes into parallel cacheable GETs', async () => {
    const requests: Request[] = []
    const fetch = async (url: string, init: RequestInit) => {
      requests.push(new Request(url, init))
      return new Response(encodeKernelCbor({ result: { nodes: [], absent: [] } }) as BodyInit, {
        headers: { 'content-type': 'application/cbor' },
      })
    }
    const base = 'http://service.test/log'
    const client = connectLogService(base, { fetch })
    const hash = 'a'.repeat(64)
    const options = { encodings: ['deflate-raw'] }
    await client.getContent('log', [hash], options)
    // 64 hashes fit in one compact GET URL (< 3 KiB)
    const batch64 = Array.from({ length: 64 }, (_, i) => i.toString(16).padStart(64, '0'))
    await client.getContent('log', batch64, options)
    // 100 hashes split into 2 compact GETs (64 + 36)
    const batch100 = Array.from({ length: 100 }, (_, i) => i.toString(16).padStart(64, '0'))
    await client.getContent('log', batch100, options)
    expect(requests.map(r => r.method)).toEqual(['GET', 'GET', 'GET', 'GET'])
    expect(requests[0]!.url).toBe(`${base}/getContent?protocol=${CHRONOLOG_PROTOCOL}&${encodeCompactContentQuery('log', [hash], options)}`)
    expect(requests[1]!.url.length).toBeLessThan(3100)
  })

  it('requires CBOR binary on putContent (rejects JSON with 415) and sends putContent/submitEntries as CBOR', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const handler = createLogServiceHandler(host)
    const base = 'http://service.test/log'
    const jsonRefused = (await handler(new Request(spoken(`${base}/putContent`), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: encodeLogWire([{}]),
    })))!
    expect(jsonRefused.status).toBe(415)
    const seenTypes: Record<string, string | null> = {}
    const client = connectLogService(base, { fetch: async (url, init) => {
      const req = new Request(url, init)
      const method = new URL(url).pathname.split('/').at(-1)!
      seenTypes[method] = req.headers.get('content-type')
      return (await handler(req))!
    } })
    const owner = createLogIdentity()
    const { logId } = await createLog(client, { creator: owner, domains: [{ domain: 'd', isDefaultDomain: true, topics: ['t'] }] })
    const data = new Uint8Array([1, 2, 3, 4])
    const hash = computeCasHash(data)
    const putReq = signHostRequest({ to: HERE,
      action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(),
      body: { nodes: [{ hash, encoded: encodeCasNode(data, []), partition: 'public' as const }], roots: [hash] },
    })
    expect(await client.putContent(putReq)).toEqual({ stored: 1 })
    expect(seenTypes.putContent).toBe('application/cbor')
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
    const pending = client.getContent('log', [hash], { encodings: ['deflate-raw'], signal: ac.signal })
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
    const { logId } = await createLog(client, { creator: owner, creatorAccountId: 'artifact-owner', domains: [
      { domain: 'd', isDefaultDomain: true, topics: ['t'] },
    ] })
    const node = (data: Uint8Array) => ({ hash: computeCasHash(data), encoded: encodeCasNode(data, []), partition: 'public' as const })
    const upload = (nodes: ReturnType<typeof node>[]) => signHostRequest({ to: HERE,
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
        epoch: 1,
        epochKey: key,
        recipientPublicKeyHex: who.publicKeyHex,
        recipientWrapPublicKey: who.wrapPublicKey,
        pseudonymSeed,
      })
    const genesis = await createLog(client, {
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [
        { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
        { domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, topics: ['notes'] },
      ],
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
      })
    const memberSession = session(client, member)
    expect((await memberSession.bootFromHost()).unwrappedLockboxCount).toBe(1)
    await memberSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'hidden' }, authorTimeMs: Date.now() })
    await memberSession.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { text: 'public' }, authorTimeMs: Date.now() })
    expect((await memberSession.syncWithHost()).pushedCount).toBe(2)

    const before = await first.boot({ logId: genesis.logId })
    await expect(first.service.pullAfter(genesis.logId, 'team', '')).rejects.toThrow('PULL_UNAUTHORIZED')
    await expect(first.service.getEntriesByFactIds(genesis.logId, 'team', [])).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(
      await first.service.getEntriesByFactIds(genesis.logId, 'team', [], {
        reader: signHostRequest({ to: HERE, action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: member }),
      }),
    ).toEqual([])

    // Restart: a new host on the same store reads what the last one committed, signatures and all
    const second = openLogServiceHost({ origins: [HERE], identity, store })
    const after = await second.boot({ logId: genesis.logId })
    expect(after.deltaEntries).toEqual(before.deltaEntries)
    const feed = async (h: LogServiceHost) => (await h.service.pullAfter(genesis.logId, 'feed', '')).entries.map(e => e.factId)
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
      const writer = openLogServiceHost({ origins: [HERE], identity, store })
      const genesis = await createLog(writer, {
        creator: owner,
        domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }],
      })
      const session = new LogSession({
        logId: genesis.logId, identity: owner, host: writer, domains: genesis.domains, programs: [notes],
        initialBindings: [{ domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] }],
      })
      for (let i = 0; i < history; i++) await session.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i }, authorTimeMs: Date.now() })
      await session.syncWithHost()
      // Reads of the domain's Negentropy index (a B+tree) grow with its height, the rest not at all
      // The service's cursor at the end of what it holds
      let tip = ''
      for (;;) {
        const page = await writer.pullAfter(genesis.logId, 'feed', tip)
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
      expect((await reopened.pullAfter(genesis.logId, 'feed', tip)).entries).toHaveLength(1)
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
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    let t = Date.now()
    const admission = (authorTimeMs: number) => createAuthorityFact({
      logId: genesis.logId, author: owner, authorTimeMs,
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader'),
    })
    // Signature checks (memo hits included), hashes and authority records read back for one admission
    // at the tip: a fold of the whole authority reads every fact again, however it checks them
    const checksFor = async (): Promise<{ checks: number; hashes: number; reads: number }> => {
      const count = () => { const c = perfCounters(); return { checks: (c['mldsa65.verify'] ?? 0) + (c['mldsa65.memo'] ?? 0), hashes: c['sha256Sync'] ?? 0, reads: authorityReads } }
      const before = count()
      expect((await service.submitAuthorityFact(genesis.logId, admission(++t))).ok).toBe(true)
      const after = count()
      return { checks: after.checks - before.checks, hashes: after.hashes - before.hashes, reads: after.reads - before.reads }
    }
    for (let i = 0; i < 4; i++) expect((await service.submitAuthorityFact(genesis.logId, admission(++t))).ok).toBe(true)
    const at5 = await checksFor()
    for (let i = 0; i < 40; i++) expect((await service.submitAuthorityFact(genesis.logId, admission(++t))).ok).toBe(true)
    const at45 = await checksFor()
    expect(at45).toEqual(at5)
    // The incrementally kept registers equal a fold from the store: a fresh service over a copy of
    // the store takes the same facts (one at the tip, then one dated inside the history) to the same rows
    const copy = new MemoryBytesStore()
    await copy.putMany(await store.entries())
    const cold = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: copy })
    for (const fact of [admission(++t), admission(t - 20)]) {
      const warmRes = await service.submitAuthorityFact(genesis.logId, fact)
      const coldRes = await cold.submitAuthorityFact(genesis.logId, fact)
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
      const { logId } = await createLog(host, { creator: owner, domains: [{ domain: 'public', isDefaultDomain: true, topics: ['app'] }, { domain: 'inner', privacy: { content: { group: 'd4'.repeat(32) } }, topics: ['notes'] }] })
      const bytes = new Uint8Array([42]), hash = computeCasHash(bytes)
      const signed = { logId, signer: owner, issuedAtMs: Date.now() }
      const put = () => signHostRequest({ to: HERE, ...signed, action: 'put_content', body: { nodes: [{ hash, encoded: encodeCasNode(bytes), partition: 'public' as const }], roots: [hash] } })
      await host.putContent(put())
      await host.putContent(put())
      expect(sweepRows).toEqual([0, 0])
      expect(await host.service.hasCasNode(hash)).toBe(true)
      expect((await host.getContent(logId, [hash])).nodes).toHaveLength(1)
      const publicFact = signFact({ v: 1, author: owner.publicKey, authorTime: signed.issuedAtMs, target: { kind: 'log', logId }, label: 'public',
        parts: [{ kind: 'command', topic: 'app', command: 'add', input: { ref: `cas:sha256-${hash}` } }], content: [hash] }, owner.signingSeed)
      expect((await host.submitEntry(logId, { domain: 'public', publicFact })).ok).toBe(true)
      expect(await host.holdsContent(logId, [hash])).toEqual({ held: [hash] })
      await publishCheckpointClaim(host, logId, { domain: 'public', throughMs: signed.issuedAtMs, stateRoot: hash, state: null, signer: owner, bundle: { refs: [hash], roots: [hash] } })
      const readStart = keys.length
      writes = 0
      await host.boot({ logId, reader: bootAs(owner, logId, signed.issuedAtMs) })
      const signPull = () => signHostRequest({ to: HERE, ...signed, action: 'pull', body: { domain: 'inner' } })
      const reader = signPull()
      await host.pullAfter(logId, 'inner', '', { reader })
      await host.pullAfter(logId, 'inner', '', { reader })
      await host.reconcileUnsequenced(logId, 'inner', { v: 1, ranges: [] }, { reader: signPull() })
      await host.getEntriesByFactIds(logId, 'inner', [], { reader: signPull() })
      const box = { group: 'team', epoch: 1, recipientHex: owner.publicKeyHex }
      await host.fetchLockbox(logId, signHostRequest({ to: HERE, ...signed, action: 'fetch_lockbox', body: box }))
      await host.lockboxPresence(logId, signHostRequest({ to: HERE, ...signed, action: 'lockbox_presence', body: { epochs: [] } }))
      await host.listLockboxes(logId, signHostRequest({ to: HERE, ...signed, action: 'list_lockboxes', body: { recipientHex: owner.publicKeyHex } }))
      expect(writes).toBe(0)
      expect(keys.slice(readStart).filter(k => k.startsWith('nonce'))).toEqual([])
      expect(await host.deleteLog(signHostRequest({ to: HERE, ...signed, action: 'delete_log', body: {} }))).toMatchObject({ deletedNodes: 1 })
    } finally { db.close() }
  })

  it('a warm transfer cannot grant another log access or expose mutable cache bytes', async () => {
    const owner = createLogIdentity()
    const host = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(),
      sharedContent: { store: new MemoryBytesStore(), holdsWhole: async () => false } })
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
      creator: owner, creatorAccountId: 'owner', finality: notaryPolicy(identity.publicKeyHex, { slackMs: 20, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    const { logId } = genesis
    const sent: Parameters<LogServiceApi['submitEntries']>[1][] = []
    const link = new Proxy(host, { get: (target, name) => name !== 'submitEntries' ? Reflect.get(target, name) as unknown : (id: string, params: typeof sent[0]) => {
      sent.push(params)
      return target.submitEntries(id, params)
    } })
    const open = () => LogApplicationSession.open({ genesis, identity: owner, host: link, store: kept, syncIntervalMs: 50 })
    const stored = async (from: LogServiceHost) => (await from.pullAfter(logId, 'app', '')).entries.map(e => e.factId)
    let app = await open()
    await app.sync()
    const module = await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text] }; }, query(s) { return s ?? []; } };'), [], 'public')
    expect((await app.session.bindTopic({ domain: 'app', topic: 'notes', module: `cas:sha256-${module}` })).ok).toBe(true)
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
    const factId = computeFactId(sent[0]!.items[0]!.publicFact!)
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
    expect(await host.submitEntries(logId, sent.at(-1)!)).toMatchObject([{ ok: true, entry: { factId } }])
    const fresh = openLogServiceHost({ origins: [HERE], identity, store })
    for (const service of [host, fresh]) expect((await stored(service)).filter(id => id === factId)).toEqual([factId])
    await app.close()
  }, 30_000)

  it('a write is accepted once it is stored, also if telling others of it fails', async () => {
    const owner = createLogIdentity()
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore(), autoAnchor: false })
    const { logId } = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['app'] }] })
    let heard = 0
    host.service.signalListener = () => { heard++ }
    const [first, second] = [1, 2].map(n => ({ domain: 'app', publicFact: signFact({ v: 1, author: owner.publicKey, authorTime: Date.now() + n, target: { kind: 'log', logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'app', command: 'add', input: { n } }] }, owner.signingSeed) }))
    const random = vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(() => { throw new Error('no random numbers') })
    try {
      expect(await host.submitEntry(logId, first!)).toMatchObject({ ok: true })
      expect(random).toHaveBeenCalled()
    } finally { random.mockRestore() }
    expect(heard).toBe(0)
    expect(await host.submitEntry(logId, second!)).toMatchObject({ ok: true })
    expect(heard).toBe(1)
    expect((await host.pullAfter(logId, 'app', '')).entries).toHaveLength(2)
  })

  it('tells who listens for authority changes only of those it stored', async () => {
    const store = new MemoryBytesStore(), owner = createLogIdentity(), member = createLogIdentity()
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
    const { logId } = await createLog(host, { creator: owner })
    const heard: string[] = []
    host.service.authorityListener = (_id, change) => heard.push(change.factId)
    vi.spyOn(store, 'conditionalBatch').mockImplementationOnce(async () => { throw new Error('store unavailable') })
    const admit = () => admitPrincipal(host, logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
    await expect(admit()).rejects.toThrow('store unavailable')
    expect(heard).toEqual([])
    await admit()
    expect(heard).toHaveLength(1)
  })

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
    expect(await host.getContent(logId, [keep.hash, fresh.hash])).toMatchObject({ nodes: [keep], absent: [fresh.hash] })
    expect(await store.get(`cas/pub/${fresh.hash}`)).toBeNull()
    await host.putContent(retry)
    expect((await host.getContent(logId, [fresh.hash])).absent).toEqual([])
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
      const key = `request:${logId}:${owner.publicKeyHex}:${renewed.nonce}`
      await store.put(LogStoreKeys.nonce(key), encodeRecord(now - 1))
      await store.put(LogStoreKeys.nonceExpiry(now - 1, key), encodeRecord(1))
      for (let i = 0; i < 80; i++) await store.put(LogStoreKeys.nonceExpiry(1, `test${i}`), encodeRecord(1))
      await host.putContent(renewed)
      await expect(open().putContent(renewed)).rejects.toThrow('REQUEST_REPLAYED')
      expect(sweepRows).toEqual([64, 16])
    } finally { db.close() }
  })

  it.each(['17', 'Thu, 01 Jan 2026 00:00:17 GMT'])('exposes HTTP 429 Retry-After %s even for a non-JSON response', async header => {
    const now = vi.spyOn(Date, 'now').mockReturnValue(Date.parse('Thu, 01 Jan 2026 00:00:00 GMT'))
    try {
      const client = connectLogService('http://service.test', { fetch: async () => new Response('busy', { status: 429, headers: { 'Retry-After': header } }) })
      await expect(client.info()).rejects.toMatchObject({ status: 429, retryAfterMs: 17_000 })
    } finally { now.mockRestore() }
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
    const post = (path: string, body: string) => handler(new Request(spoken(`http://service.test${path}`), { method: 'POST', body }))
    expect((await post('/log/info', '[]'))!.status).toBe(200)
    expect((await post('/log/openLog', '[]'))!.status).toBe(404)
    expect((await post('/log/issueJoinAttestation', '[]'))!.status).toBe(404)
    expect((await post('/log/info', '{"a":1}'))!.status).toBe(400)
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
    const multiByteBody = JSON.stringify(['€'.repeat(30)]) // 30 chars -> 90 UTF-8 bytes (> 64)
    const res = await handler(new Request(spoken('http://service.test/log/info'), { method: 'POST', body: multiByteBody }))
    expect(res!.status).toBe(413)
  })

  it('requires reader auth for reconcileUnsequenced on private domains and preserves cursor on publishExportedView', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [
        { domain: 'pub', isDefaultDomain: true, topics: ['app'] },
        { domain: 'priv', privacy: { content: { group: 'ee'.repeat(32) } }, isDefaultDomain: false, topics: ['secret'] },
      ],
    })
    const emptyMsg = { v: 1 as const, ranges: [] }
    await expect(host.reconcileUnsequenced(genesis.logId, 'priv', emptyMsg)).rejects.toThrow('PULL_UNAUTHORIZED')
    const reader = signHostRequest({ to: HERE, action: 'pull', logId: genesis.logId, body: { domain: 'priv' }, issuedAtMs: Date.now(), signer: owner })
    const rec = await host.reconcileUnsequenced(genesis.logId, 'priv', emptyMsg, { reader })
    expect(rec.haveIds).toEqual([])

    // The cut is signed by the log's creator, not the service
    const view = await publishExportedView(host, genesis.logId, owner, { domain: 'pub', viewName: 'items', entries: [['k1', new Uint8Array([1])]] })
    expect(view.cut).toMatchObject({cutTimeMs:view.cutTimeMs,viewRoot:view.viewRoot,logId:genesis.logId})
    expect((await host.pullAfter(genesis.logId,'pub','')).entries).toEqual([])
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
    const frame = (signer = owner) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId, author: signer.publicKeyHex, session: 'ef'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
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
    const early = client.relaySignalFrame!(logId, frame(), null)
    await new Promise(resolve => setTimeout(resolve, 20))
    release()
    await expect(early).resolves.toMatchObject({ seq: 1 })
    await expect(client.relaySignalFrame!(logId, frame(), null)).resolves.toMatchObject({ seq: 2 })
    expect(served.sockets[0]!.sent).toMatchObject([{ logId }, { relay: 1 }, { relay: 2 }])
    // The service's refusal is the call's
    await expect(client.relaySignalFrame!(logId, frame(createLogIdentity()), null)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    // A stream that closes before it answers a frame: the frame fails, and is not sent again by request
    served.state.dropRelays = true
    await expect(client.relaySignalFrame!(logId, frame(), null)).rejects.toThrow('SIGNAL_STREAM_CLOSED')
    await watching
    expect(served.requests).toEqual([])
    // The service takes no signal request at all
    for (const method of ['relaySignalFrame', 'readSignals']) {
      const res = await served.fetch(spoken(`http://service.test/log/${method}`), { method: 'POST', headers: { 'content-type': 'application/json' }, body: encodeLogWire([logId, frame(), null]) })
      expect(res.status).toBe(404)
    }
    stop.abort()
  })

  it('opens another stream within the cap when the socket drops, and presence arrives on it with no request', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), member = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'reader' })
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
      await vi.waitFor(() => expect(b.presence.get(owner.publicKeyHex)?.online).toBe(true), { timeout: 5_000 })
      // b's socket drops: it opens another within the first retry (250 ms, a quarter more at most)
      const before = forB.sockets.length
      const droppedAt = Date.now()
      forB.drop()
      await vi.waitFor(() => expect(forB.sockets.length).toBe(before + 1), { timeout: 2_000, interval: 10 })
      expect(Date.now() - droppedAt).toBeLessThan(1_000)
      // a's presence reaches b on the new stream
      await a.presence.set({ name: 'ada' })
      await vi.waitFor(() => expect(b.presence.get(owner.publicKeyHex)?.state).toEqual({ name: 'ada' }), { timeout: 5_000 })
      expect(signalRequests()).toEqual([])
    } finally {
      await a.close()
      await b.close()
    }
  })

  it('a session with signals: false syncs facts and makes no signal request or socket at all', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const served = signalService(host)
    const opened: string[] = []
    const realm = globalThis as { WebSocket?: unknown }
    const before = realm.WebSocket
    realm.WebSocket = class { constructor(url: string) { opened.push(url) } }
    try {
      const client = connectLogService('http://service.test/log', { fetch: served.fetch, signals: false })
      expect(client.watchSignals).toBeUndefined()
      expect(client.relaySignalFrame).toBeUndefined()
      const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: client, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      try {
        expect(reader.session.canWatchSignals).toBe(false)
        const module = `cas:sha256-${await writer.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
        expect((await writer.session.bindTopic({ domain: 'feed', topic: 'feed', module, initialState: [] })).ok).toBe(true)
        await writer.sync()
        await (await writer.write('feed', 'add', 'one')).materialized()
        await writer.sync()
        await reader.sync()
        expect(await reader.query('feed', null)).toEqual(['one'])
        // Listening asks for nothing: there is no stream to hear on
        const stop = new AbortController()
        void (async () => { for await (const _ of reader.signals.subscribe({ signal: stop.signal })) { /* nothing comes */ } })()
        await new Promise(resolve => setTimeout(resolve, 300))
        stop.abort()
        expect(opened).toEqual([])
        expect(served.requests.filter(path => /Signal/u.test(path))).toEqual([])
        expect(served.sockets).toEqual([])
      } finally {
        await reader.close()
      }
    } finally {
      realm.WebSocket = before
      await writer.close()
    }
  })

  it('lets an anonymous guest send, read and watch signals when anyone can write', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const { logId } = await createLog(host, {
      creator: owner,
      // Anyone writes to `app` (a write grant on the topic); the page itself grants signed-in writers
      initialAuthority: [{ relation: 'grant', subject: ANYONE, role: 'writer', target: 'topic:app' }],
    })
    let seq = 0
    const send = (signer: LogPrincipalIdentity, text: string) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId, author: signer.publicKeyHex, session: 'cd'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
        topic: 'presence', to: null, body: { kind: 'clear', text: JSON.stringify(text) },
      }).bytes
    }
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    const hello = send(owner, 'hello')
    await host.relaySignalFrame(logId, hello, null)
    await expect(host.relaySignalFrame(logId, send(guest, 'here'), null)).resolves.toMatchObject({ seq: 2 })
    const signals = [{ from: signalKeyId(owner.publicKeyHex), payload: { f: hello } }]
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.publicKeyHex, signerId: signalKeyId(guest.publicKeyHex), cursor: 2, signals })
    expect(await host.service.canReadLog(logId, guest.publicKeyHex)).toBe(true)
  })

  it('relays a signed signal frame on the frame\'s own signature, and refuses a forged, misaddressed, replayed or outsider\'s frame', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const outsider = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner, initialAuthority: admitAs(member.publicKeyHex, 'reader') })
    let seq = 0
    const frame = (signer: LogPrincipalIdentity, to: string | null, signedLogId = logId) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(signer.signingSeed, {
        logId: signedLogId, author: signer.publicKeyHex, session: 'ab'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
        topic: 'chat', to: to === null ? null : signalRecipientDigest(to), body: { kind: 'clear', text: '"hi"' },
      }).bytes
    }
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer: member, issuedAtMs: Date.now(), body: {} })
    // Addressed to the member: relayed to it, as the frame itself
    const addressed = frame(owner, member.publicKeyHex)
    await expect(host.relaySignalFrame(logId, addressed, member.publicKeyHex)).resolves.toMatchObject({ seq: 1 })
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [{ from: signalKeyId(owner.publicKeyHex), to: signalKeyId(member.publicKeyHex), topic: 'chat', payload: { f: addressed } }] })
    // The same frame again is a replay
    await expect(host.relaySignalFrame(logId, addressed, member.publicKeyHex)).rejects.toThrow('SIGNAL_REQUEST_REPLAYED')
    // Handed to another recipient than the one it names
    await expect(host.relaySignalFrame(logId, frame(owner, member.publicKeyHex), owner.publicKeyHex)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    await expect(host.relaySignalFrame(logId, frame(owner, member.publicKeyHex), null)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    // A group frame may go to any one member
    await expect(host.relaySignalFrame(logId, frame(owner, null), member.publicKeyHex)).resolves.toMatchObject({ seq: 2 })
    // A forged signature, a frame of another log, and an outsider's frame
    const forged = frame(owner, null)
    forged[forged.length - 10]! ^= 1
    await expect(host.relaySignalFrame(logId, forged, null)).rejects.toThrow('SIGNAL_REQUEST_INVALID')
    await expect(host.relaySignalFrame(logId, frame(owner, null, 'f'.repeat(64)), null)).rejects.toThrow('SIGNAL_REQUEST_INVALID')
    await expect(host.relaySignalFrame(logId, frame(outsider, null), null)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    // A recipient the log's authority lists goes by key id, resolved by the relay
    const byId = frame(owner, member.publicKeyHex)
    await expect(host.relaySignalFrame(logId, byId, signalKeyId(member.publicKeyHex))).resolves.toMatchObject({ seq: 3 })
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [{ payload: { f: addressed } }, { seq: 2 }, { to: signalKeyId(member.publicKeyHex), payload: { f: byId } }] })
    // An id the authority does not list, and a listed id of another than the frame names
    await expect(host.relaySignalFrame(logId, frame(owner, outsider.publicKeyHex), signalKeyId(outsider.publicKeyHex))).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    await expect(host.relaySignalFrame(logId, frame(owner, member.publicKeyHex), signalKeyId(owner.publicKeyHex))).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    // A group frame handed to an unlisted id is refused, never widened to every reader
    await expect(host.relaySignalFrame(logId, frame(owner, null), signalKeyId(outsider.publicKeyHex))).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
    // An unlisted recipient still goes by its whole key
    await expect(host.relaySignalFrame(logId, frame(owner, outsider.publicKeyHex), outsider.publicKeyHex)).resolves.toMatchObject({ seq: 4 })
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
      grants: who === null ? [] : [{ subject: who === 'anyone' ? ANYONE : SIGNED_IN, role: 'writer', target: topic }],
      ...(privateDefault ? { domains: [
        { domain: 'feed', isDefaultDomain: false, topics: ['feed'] },
        { domain: 'team', privacy: { content: { group: 'ee'.repeat(32) } }, isDefaultDomain: true, topics: ['notes'] },
      ] } : {}),
    })
    const poll = () => signHostRequest({ to: HERE, action: 'signal_poll', logId, signer, issuedAtMs: Date.now(), body: {} })
    const issuedAtMs = Date.now()
    const frame = signLogSignalFrame(signer.signingSeed, {
      logId, author: signer.publicKeyHex, session: 'ef'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
      topic: 'presence', to: null, body: { kind: 'clear', text: '"here"' },
    }).bytes
    await expect(host.relaySignalFrame(logId, frame, null)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    if (!privateDefault && !suspended) {
      await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: signer.publicKeyHex, signals: [] })
      expect(await host.service.canReadLog(logId, signer.publicKeyHex)).toBe(true)
      return
    }
    await expect(host.service.authorizeSignalWatch(poll())).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    expect(await host.service.canReadLog(logId, signer.publicKeyHex)).toBe(false)
  })

  it('backs off unauthorized signal watches and resumes on an authority grant', async () => {
    const mode = 'watch'
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const guest = createLogIdentity()
    const group = 'a'.repeat(64), key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, initialGroups: [groupEpoch(group, key)], domains: [{ domain: 'private', privacy: { content: { group } }, isDefaultDomain: true, topics: ['app'] }] })
    const { logId } = genesis
    const attempts: string[] = []
    const watchSignals: LogServiceApi['watchSignals'] = async (request, onSignals, signal) => {
      attempts.push('watch')
      onSignals(await host.service.authorizeSignalWatch(request))
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
    }
    const client: LogServiceApi = { ...host, watchSignals }
    const sender = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    sender.session.setGroupKey(group, 1, key)
    await sender.sync()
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
      await admitPrincipal(host, logId, { admitter: owner, principalHex: guest.publicKeyHex, role: 'reader' })
      app.session.setGroupKey(group, 1, key)
      await sender.signals.send('presence', 'hello')
      await app.sync()
      await vi.advanceTimersByTimeAsync(0)
      expect(attempts[2]).toBe(mode)
      await expect(next).resolves.toMatchObject({ value: { topic: 'presence', payload: 'hello' } })
    } finally {
      await app.close()
      await sender.close()
      await stream.return?.()
      vi.useRealTimers()
    }
  })

  it('opens another signal stream soon after each failure, waiting at most 4 s (a quarter more at random), and never reads by request', async () => {
    const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: createLogIdentity() })
    const attempts: number[] = []
    const client: LogServiceApi = {
      ...host,
      // Every stream fails: offline, then a socket that closes before its first batch, and so on
      watchSignals: async () => {
        attempts.push(Date.now())
        if (attempts.length % 2 === 1) throw new Error('offline')
      },
    }
    vi.useFakeTimers()
    const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: client, store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    const stream = app.signals.subscribe()[Symbol.asyncIterator]()
    const next = stream.next()
    try {
      await vi.waitFor(() => expect(attempts).toHaveLength(1))
      await vi.advanceTimersByTimeAsync(60_000)
      const gaps = attempts.slice(1).map((at, i) => at - attempts[i]!)
      // 250 ms, doubling, at most 4 s, each a quarter more at most (and the stream's own setup, here
      // well under 250 ms more)
      expect(gaps[0]).toBeGreaterThanOrEqual(250)
      expect(gaps[0]).toBeLessThan(500)
      expect(Math.max(...gaps)).toBeLessThan(5_250)
      expect(gaps.slice(5).every(gap => gap >= 4_000)).toBe(true)
      expect(attempts.length).toBeGreaterThanOrEqual(15)
    } finally {
      await app.close()
      await stream.return?.()
      await next.catch(() => undefined)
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
      domains: [
        { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
        { domain: 'team', privacy: { content: { group } }, topics: ['notes'] },
      ],
      initialGroups: [groupEpoch(group, key, 1, [pseudonym.publicKey])],
    })
    const pull = () =>
      host.service.pullAfter(genesis.logId, 'team', '', {
        reader: signHostRequest({ to: HERE, action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: owner }),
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

  it('answers a retry of a fact it holds with that entry, though the author was suspended since', async () => {
    const suspended = new Set<string>()
    const host = openLogServiceHost({
    origins: [HERE],
      identity: createLogIdentity(),
      store: new MemoryBytesStore(),
      suspendedAccount: (_logId, accountId) => suspended.has(accountId),
    })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'agent:a2', domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const fact = (n: number) => signFact(
      { v: 1, author: owner.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public', parts: [{ kind: 'command', topic: 'feed', command: 'add', input: { n } }] },
      owner.signingSeed,
    )
    const first = fact(1)
    // Stored, and its answer lost: the author retries the same signed fact
    const [stored] = await host.service.submitEntries(genesis.logId, { domain: 'feed', items: [{ publicFact: first }] })
    expect(stored).toMatchObject({ ok: true })
    suspended.add('agent:a2')
    const [retried] = await host.service.submitEntries(genesis.logId, { domain: 'feed', items: [{ publicFact: first }] })
    expect(retried).toMatchObject({ ok: true, entry: { factId: (stored as { readonly entry: { readonly factId: string } }).entry.factId } })
    // Nearest other: a new fact of the suspended author is refused
    const [fresh] = await host.service.submitEntries(genesis.logId, { domain: 'feed', items: [{ publicFact: fact(2) }] })
    expect(fresh).toMatchObject({ ok: false, code: 'PRINCIPAL_SUSPENDED' })
  })
})

it('overlaps independent cold reads and drains a failed pull before the next request', async () => {
  const store = new MemoryBytesStore(), identity = createLogIdentity()
  const { logId } = await createLog(openLogServiceHost({ origins: [HERE], identity, store }), { creator: createLogIdentity() })
  const domain = LogStoreKeys.domain(logId, 'authority')
  const entries = domain + '/e/', anchors = domain + '/a/'
  const active = new Set<string>(), overlaps = new Set<string>()
  let fail = false
  const scan = store.iteratePrefix.bind(store)
  store.iteratePrefix = async function* (prefix, options) {
    for (const other of active) overlaps.add([other, prefix].sort().join('|'))
    active.add(prefix)
    try {
      await Promise.resolve()
      if (fail && prefix === entries) throw Error('entry read interrupted')
      if (fail && prefix === anchors) await new Promise(resolve => setTimeout(resolve, 5))
      yield* scan(prefix, options)
    } finally { active.delete(prefix) }
  }
  const host = openLogServiceHost({ origins: [HERE], identity, store })
  const page = await host.pullAfter(logId, 'authority', '')
  expect(overlaps).toContain([entries, anchors].sort().join('|'))
  overlaps.clear()
  const fresh = await host.boot({ logId })
  expect(overlaps).toContain([entries, anchors].sort().join('|'))
  expect(fresh.firstPages.authority).toMatchObject({ more: false })
  expect(fresh.anchorCursors?.authority).toEqual(page.nextAnchors)
  expect((await host.boot({ logId, cursors: { authority: page.next } })).firstPages.authority).toBeUndefined()
  fail = true
  await expect(host.boot({ logId })).rejects.toThrow('entry read interrupted')
  expect(active.size).toBe(0)
  await expect(host.pullAfter(logId, 'authority', '')).rejects.toThrow('entry read interrupted')
  expect(active.size).toBe(0)
  fail = false
  expect(await host.pullAfter(logId, 'authority', '')).toEqual(page)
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
  expect(await host.holdsContent(logId, [rootHash, brokenHash])).toEqual({ held: [rootHash] })
})

it('runs concurrent public and authenticated boot reads without serializing behind the write queue while rejecting invalid boot proofs', async () => {
  const base = new MemoryBytesStore()
  const active = new Set<string>()
  let peakConcurrent = 0
  let releaseReads: (() => void) | null = null
  let barrierPromise: Promise<void> | null = null
  const store: BytesStore = {
    get: k => base.get(k),
    put: (k, v) => base.put(k, v),
    delete: k => base.delete(k),
    conditionalBatch: (condition, changes) => base.conditionalBatch(condition, changes),
    iteratePrefix: async function* (prefix, options) {
      if (barrierPromise !== null && prefix.includes('app')) {
        active.add(prefix + Math.random())
        if (active.size > peakConcurrent) peakConcurrent = active.size
        if (active.size >= 2) releaseReads?.()
        await barrierPromise
      }
      yield* base.iteratePrefix(prefix, options)
    },
  }
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['app'] }] })

  // Two concurrent public boots overlap storage reads concurrently
  barrierPromise = new Promise(resolve => { releaseReads = resolve })
  const [b1, b2] = await Promise.all([host.boot({ logId }), host.boot({ logId })])
  expect(b1.genesis.logId).toBe(logId)
  expect(b2.genesis.logId).toBe(logId)
  expect(peakConcurrent).toBeGreaterThanOrEqual(2)

  // Two concurrent authenticated boots also overlap storage reads
  active.clear()
  peakConcurrent = 0
  barrierPromise = new Promise(resolve => { releaseReads = resolve })
  const proof1 = bootAs(owner, logId, Date.now())
  const proof2 = bootAs(owner, logId, Date.now())
  const [a1, a2] = await Promise.all([host.boot({ logId, reader: proof1 }), host.boot({ logId, reader: proof2 })])
  expect(a1.authenticated).toBe(true)
  expect(a2.authenticated).toBe(true)
  expect(peakConcurrent).toBeGreaterThanOrEqual(2)

  // The same request reads once more
  barrierPromise = null
  expect((await host.boot({ logId, reader: proof1 })).authenticated).toBe(true)
  // Corrupted signature rejected immediately
  const badProof = { ...proof2, signature: new Uint8Array(proof2.signature.length) }
  await expect(host.boot({ logId, reader: badProof })).rejects.toThrow('REQUEST_SIGNATURE_INVALID')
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
  const heldRes = await host.holdsContent(logId, [root1, ...branches])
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
  const toSend = await contentToPublish(cas, [root2], coldHostHolds, async asked => (await host.holdsContent(logId, asked)).held)
  // Must skip all 15 unchanged branches (120 leaves + 15 branch nodes = 135 nodes skipped!)
  // Only root2, dirtyBranch15, and the 8 leaves of branch 15 (10 nodes total) should be sent!
  expect(toSend.length).toBeLessThanOrEqual(10)
  expect(toSend).toContain(root2)
  expect(toSend).toContain(dirtyBranch15)
  expect(toSend).toContain(dirtyLeaf)
  for (let b = 0; b < 15; b++) expect(toSend).not.toContain(branches[b])
})

it('reads what a log has of the nodes of an upload together', async () => {
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  let getManyCalls = 0
  let getManyMaxBatch = 0
  ;(store as { getMany?: (ks: readonly string[]) => Promise<(Uint8Array | null)[]> }).getMany = ks => {
    getManyCalls++
    getManyMaxBatch = Math.max(getManyMaxBatch, ks.length)
    return Promise.all(ks.map(k => store.get(k)))
  }
  const host = new LogService({ origins: [HERE], identity: createLogIdentity(), store })
  const { logId } = await createLog(host, {
    creator: owner, creatorAccountId: 'owner',
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const leaves: string[] = []
  for (let i = 0; i < 40; i++) leaves.push(await cas.put(new TextEncoder().encode(`leaf-${i}`), [], 'public'))
  const root = await cas.put(new TextEncoder().encode('root'), leaves, 'public')
  const subgraph = await cas.collectSubgraph([root], { allowedPartition: 'public' })
  getManyCalls = 0
  getManyMaxBatch = 0
  await host.putContent(signHostRequest({
    to: HERE,
    logId,
    action: 'put_content',
    body: {
      nodes: subgraph.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })),
      roots: [root],
    },
    issuedAtMs: Date.now(),
    signer: owner,
  }))
  expect(getManyCalls).toBeGreaterThanOrEqual(1)
  expect(getManyMaxBatch).toBeGreaterThanOrEqual(41)
})

it('skips authorityRows and authority-history scans across stateless LogService instances via authorityCache and timeMs fast path', async () => {
  const { createLogAuthorityCache } = await import('./log-service.js')
  const owner = createLogIdentity()
  const store = new MemoryBytesStore()
  const authorityCache = createLogAuthorityCache()
  const host1 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const { logId } = await createLog(host1, {
    creator: owner, creatorAccountId: 'owner',
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }],
  })
  const authPrefix = LogStoreKeys.domain(logId, 'authority') + '/e/'
  const regPrefix = LogStoreKeys.authorityRows(logId)
  const makeFact = (n: number, authorTime: number) => signFact({
    v: 1,
    author: owner.publicKey,
    target: { kind: 'log', logId },
    label: 'public',
    authorTime,
    parts: [{ kind: 'command', topic: 'os', command: 'noop', input: { n } }],
  }, owner.signingSeed)
  // Seed one fact so `service/seq` exists before measuring stateless hot-path scans.
  expect((await host1.submitEntry(logId, { domain: 'app', publicFact: makeFact(0, Date.now() + 5) })).ok).toBe(true)
  const scans: string[] = []
  const origIterate = store.iteratePrefix.bind(store)
  store.iteratePrefix = async function* (prefix, options) {
    scans.push(prefix)
    yield* origIterate(prefix, options)
  }
  // First stateless call populates authorityCache; submitEntry at t >= authority.timeMs skips authority history scan
  const host2 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const r1 = await host2.submitEntry(logId, { domain: 'app', publicFact: makeFact(1, Date.now() + 10) })
  expect(r1.ok).toBe(true)
  expect(scans.filter(p => p === authPrefix)).toEqual([])
  expect(scans.filter(p => p === regPrefix).length).toBe(1)

  // Second stateless call hits authorityCache: zero authorityRows scans AND zero authority history scans
  scans.length = 0
  const host3 = new LogService({ origins: [HERE], identity: createLogIdentity(), store, authorityCache })
  const r2 = await host3.submitEntry(logId, { domain: 'app', publicFact: makeFact(2, Date.now() + 20) })
  expect(r2.ok).toBe(true)
  expect(scans.filter(p => p === regPrefix)).toEqual([])
  expect(scans.filter(p => p === authPrefix)).toEqual([])
})

it('serves unsigned cold-start boot over cacheable GET and keeps signed/cursor boots on POST', async () => {
  const host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId } = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }],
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
  const resuming = await client.boot({ logId, cursors: { app: cold.cursors?.app ?? '' } })
  expect(resuming.genesis.logId).toBe(logId)
  expect(seen.at(-1)?.method).toBe('POST')

  // Direct GET with a reader or cursors is refused with 400
  const badSigned = (await handler(new Request(`http://service.test/log/boot?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encodeLogWire([{ logId, reader: {} }]))}`)))!
  expect(badSigned.status).toBe(400)
  const badCursor = (await handler(new Request(`http://service.test/log/boot?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encodeLogWire([{ logId, cursors: { app: '1' } }]))}`)))!
  expect(badCursor.status).toBe(400)
})

it('reads sharedContent before the log\'s own store in LogService.getContent', async () => {
  const { parentLogSharedContentSource } = await import('./log-service.js')
  const parentStore = new MemoryBytesStore()
  const parentHost = new LogService({ origins: [HERE], identity: createLogIdentity(), store: parentStore })
  const owner = createLogIdentity()
  const parent = await createLog(parentHost, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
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
    sharedContent: parentLogSharedContentSource({ logId: parent.logId, store: parentStore }),
  })
  const child = await createLog(childHost, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
  childCasGets = 0
  const got = await childHost.getContent(child.logId, [rootHash], { closure: true })
  expect(got.absent).toEqual([])
  expect(got.nodes.map(n => n.hash).sort()).toEqual([leafHash, rootHash].sort())
  expect(childCasGets).toBe(0)
})

it('a cached unsigned boot cannot backdate the next signed boot proof', async () => {
  const identity = createLogIdentity()
  const host = new LogService({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: identity, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
  const cached = await host.boot({ logId: genesis.logId })
  const boot = vi.spyOn(host, 'boot').mockResolvedValueOnce({ ...cached, nowMs: Date.now() - 290_000 })
  const session = new LogSession({ logId: genesis.logId, identity, host, domains: genesis.domains })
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
  const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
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
    polls: 'fuel',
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
  const leafRes = await client.fetchBlob!(genesis.logId, leafHash, { mediaType: 'wasm' })
  expect(leafRes).not.toBeNull()
  expect(leafRes!.headers.get('content-type')).toContain('application/wasm')
  expect(leafRes!.headers.get('cache-control')).toContain('immutable')
  expect(leafRes!.headers.get('content-length')).toBe(String(leafPayload.byteLength))
  expect(new Uint8Array(await leafRes!.arrayBuffer())).toEqual(leafPayload)

  // Multi-chunk blob-dag GET /getBlob
  const bigRes = await client.fetchBlob!(genesis.logId, bigBlob.hash)
  expect(bigRes).not.toBeNull()
  expect(bigRes!.headers.get('content-length')).toBe(String(bigPayload.byteLength))
  expect(new Uint8Array(await bigRes!.arrayBuffer())).toEqual(bigPayload)

  // Missing blob returns null cleanly
  expect(await client.fetchBlob!(genesis.logId, 'f'.repeat(64))).toBeNull()

  // warmWasiContinuationProgramFromStream: valid stream compiles & verifies
  clearWarmContinuationInstances()
  const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const manifestNode = (await localCas.get(progHash, 'public'))!
  await coldCas.put(manifestNode.bytes, manifestNode.links, 'public')
  const warmed = await warmWasiContinuationProgramFromStream(
    coldCas,
    progRef,
    (rootHash, opts) => client.fetchBlob!(genesis.logId, rootHash, opts),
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
  const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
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
  const rawRes = await client.fetchBlob!(genesis.logId, memRoot, { mediaType: 'octet-stream' })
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
    (rootHash, opts) => client.fetchBlob!(genesis.logId, rootHash, opts),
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

it('GET /getBlob?...&t=pack&e=gzip streams verified arbitrary CAS subgraphs and LogSession.fetchContent uses it automatically with clean fallback', async () => {
  const {
    CAS_BLOB_ENCODING_HEADER,
    CAS_PACK_MEDIA_TYPE,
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
  const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['os'] }] })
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

  // 1. Direct GET /getBlob?...&t=pack&e=gzip streams compressed CLPK v1 with immutable cache headers
  const packRes = await trackedClient.fetchBlob!(genesis.logId, treeRoot, { mediaType: 'pack', encoding: 'gzip' })
  expect(packRes).not.toBeNull()
  expect(packRes!.headers.get('content-type')).toContain(CAS_PACK_MEDIA_TYPE)
  expect(packRes!.headers.get('cache-control')).toContain('immutable')
  expect(packRes!.headers.get(CAS_BLOB_ENCODING_HEADER)).toBe('gzip')
  const decompressed = packRes!.body!.pipeThrough(new DecompressionStream('gzip'))
  const decodedPack = await streamDecodeCasPack(decompressed, {
    rootHash: treeRoot,
    maxBytes: 64 * 1024 * 1024,
    maxNodes: 32_768,
    maxNodeBytes: 8 * 1024 * 1024,
    onBatch: async () => {},
  })
  expect(decodedPack.complete).toBe(true)
  expect(decodedPack.nodeCount).toBe(sub.length)
  expect(decodedPack.frontier).toEqual([])

  // 2. PACK_PARTIAL stops cleanly at maxStreamPackBytes and yields exact remaining frontier
  const cappedHandler = createLogServiceHandler(host, { maxStreamPackBytes: 25_000 })
  const cappedClient = connectLogService('http://service.test/log', {
    signals: false,
    fetch: async (input, init) => (await cappedHandler(new Request(input, init)))!,
  })
  const partialRes = await cappedClient.fetchBlob!(genesis.logId, treeRoot, { mediaType: 'pack' })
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

  // 3. Automatic LogSession.fetchContent pack fast-path on pre-indexed cold tree (`[fileHash, treeRoot]`)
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

    // Step 3b: Fault on `[firstFileHash, treeRoot]` -> should fire 1 GET /getBlob?...&t=pack&e=gzip and 0 getContent calls!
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

    // Step 3c: Second fetchContent([treeRoot]) hits completeTrees with 0 network calls
    getBlobCalls = 0
    getContentCalls = 0
    expect(await reader.session.fetchContent([treeRoot])).toBe(0)
    expect(getBlobCalls).toBe(0)
    expect(getContentCalls).toBe(0)
  } finally {
    await reader.close()
  }

  // 4. Clean fallback to getContent when GET /getBlob returns 500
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
