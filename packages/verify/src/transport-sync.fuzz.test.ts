import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { frameLivePeerStream, framePeerStream, MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { openApplicationDevice } from '../../peer-session/src/device.js'
import { createApplicationSession } from '../../peer-session/src/runtime.js'
import type { ApplicationSession } from '../../peer-session/src/session.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../../peer-session/src/wrap-keys.js'
import { createHttpSyncHandler, type BlindSyncStore, type HttpSyncEndpoint } from '../../peer-session/src/http-sync.js'
import { connectHttpSync, httpSyncFactId, type HttpSyncLink } from '../../peer-session/src/http-sync-link.js'

function encodeFrames(frames: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (const f of frames) total += 4 + f.length
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  let off = 0
  for (const f of frames) {
    view.setUint32(off, f.length, false)
    out.set(f, off + 4)
    off += 4 + f.length
  }
  return out
}

function streamFromChunks(chunks: readonly Uint8Array[]): ReadableStream<Uint8Array> {
  let i = 0
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      const chunk = chunks[i++]
      if (chunk !== undefined) controller.enqueue(chunk)
      else controller.close()
    },
  })
}

function sinkWritable(out?: Uint8Array[]): WritableStream<Uint8Array> {
  return new WritableStream<Uint8Array>({
    write(chunk) { out?.push(chunk) },
  })
}

const KV_REDUCER = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    next[p.key] = p.value;
    return { ok: true, state: next };
  },
  query(state) { return state || {}; },
  describe() {
    return {
      commands: [{ name: 'set', description: 'set', input: { type: 'object', properties: { key: { type: 'string' }, value: { type: 'number' } }, required: ['key', 'value'] } }],
      queries: [{ name: 'all', description: 'all', input: { type: 'object', properties: {} } }],
    };
  },
};
`

async function makeMember() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

describe('transport framing & HTTP sync adversarial fuzz suite', () => {
  it('fast-check: framePeerStream reassembles arbitrary frames across arbitrary chunk splits identically', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.uint8Array({ minLength: 1, maxLength: 512 }), { minLength: 1, maxLength: 16 }),
        fc.array(fc.integer({ min: 1, max: 64 }), { minLength: 1, maxLength: 64 }),
        async (frames, cutSizes) => {
          const wire = encodeFrames(frames)
          const chunks: Uint8Array[] = []
          let pos = 0, ci = 0
          while (pos < wire.length) {
            const len = cutSizes[ci++ % cutSizes.length]!
            chunks.push(wire.subarray(pos, Math.min(wire.length, pos + len)))
            pos += len
          }
          const conn = framePeerStream({
            readable: streamFromChunks(chunks),
            writable: sinkWritable(),
            maxFrameBytes: 1024,
          })
          const received: Uint8Array[] = []
          for await (const frame of conn.frames()) received.push(frame)
          expect(received.length).toBe(frames.length)
          for (let i = 0; i < frames.length; i++) {
            expect(received[i]).toEqual(frames[i])
          }
          expect(conn.signal.aborted).toBe(true)
        },
      ),
      { numRuns: 40, seed: 9011 },
    )
  })

  it('fast-check: framePeerStream and frameLivePeerStream fail closed on truncation, zero-length, oversized frames, and oversized chunks', async () => {
    // 1. Random prefix truncations of valid framed payloads must always reject with PEER_FRAME_TRUNCATED.
    await fc.assert(
      fc.asyncProperty(
        fc.uint8Array({ minLength: 2, maxLength: 128 }),
        fc.integer({ min: 1, max: 131 }),
        async (frame, rawCut) => {
          const wire = encodeFrames([frame])
          const cut = Math.min(wire.length - 1, Math.max(1, rawCut % wire.length))
          const conn = framePeerStream({
            readable: streamFromChunks([wire.subarray(0, cut)]),
            writable: sinkWritable(),
            maxFrameBytes: 256,
          })
          await expect(async () => {
            for await (const _ of conn.frames()) { /* consume */ }
          }).rejects.toThrow('PEER_FRAME_TRUNCATED')
          expect(conn.signal.aborted).toBe(true)
        },
      ),
      { numRuns: 25, seed: 9012 },
    )

    // 2. Zero-length header & oversized header must reject with PEER_FRAME_TOO_LARGE.
    for (const badLen of [0, 257, 0x7fff_ffff]) {
      const bad = new Uint8Array(8)
      new DataView(bad.buffer).setUint32(0, badLen, false)
      const conn = framePeerStream({
        readable: streamFromChunks([bad]),
        writable: sinkWritable(),
        maxFrameBytes: 256,
      })
      await expect(async () => {
        for await (const _ of conn.frames()) { /* consume */ }
      }).rejects.toThrow('PEER_FRAME_TOO_LARGE')
    }

    // 3. Oversized transport chunk (> maxFrameBytes + 4) must reject with PEER_CHUNK_TOO_LARGE.
    const oversizedChunk = new Uint8Array(300)
    const connChunk = framePeerStream({
      readable: streamFromChunks([oversizedChunk]),
      writable: sinkWritable(),
      maxFrameBytes: 256,
    })
    await expect(async () => {
      for await (const _ of connChunk.frames()) { /* consume */ }
    }).rejects.toThrow('PEER_CHUNK_TOO_LARGE')

    // 4. Live lane refuses concurrent trySend (returns false) while a write is blocked, and enforces maxFrameBytes.
    let unblockWrite!: () => void
    let notifyWriteStarted!: () => void
    const writeStarted = new Promise<void>(resolve => { notifyWriteStarted = resolve })
    const blockedWritable = new WritableStream<Uint8Array>({
      write() {
        notifyWriteStarted()
        return new Promise<void>(resolve => { unblockWrite = resolve })
      },
    })
    const live = frameLivePeerStream({
      readable: streamFromChunks([]),
      writable: blockedWritable,
      maxFrameBytes: 64,
    })
    const first = live.trySend(new Uint8Array([1, 2, 3]))
    await writeStarted
    expect(await live.trySend(new Uint8Array([4, 5, 6]))).toBe(false)
    unblockWrite()
    expect(await first).toBe(true)
    await expect(live.trySend(new Uint8Array(65))).rejects.toThrow('PEER_FRAME_TOO_LARGE')
    await live.close()
  })

  it('converges private-log HTTP sync across 5xx outages, network drops, corrupted responses, tampered fact payloads, and reconnect storms without losing local writes', async () => {
    const [alice, bob, charlie] = await Promise.all([makeMember(), makeMember(), makeMember()])
    const created = await createLogGenesis({
      creator: { publicKey: alice.identity.publicKey, wrapKey: alice.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: bob.identity.publicKey, wrapKey: bob.wrap.publicKey, reader: true, writer: true },
        { publicKey: charlie.identity.publicKey, wrapKey: charlie.wrap.publicKey, reader: true, writer: false },
      ],
      privateLog: true,
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv', initialState: {} } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = async (m: Awaited<ReturnType<typeof makeMember>>) => createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      epochKeys,
    })

    const facts: Record<HttpSyncEndpoint, Map<string, Uint8Array>> = { control: new Map(), mailbox: new Map() }
    const cas = new Map<string, Uint8Array>()
    let tamperNextMailboxGet = false
    const store: BlindSyncStore = {
      listIds: scope => Promise.resolve([...facts[scope].keys()]),
      getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => {
        const bytes = facts[scope].get(id)
        if (bytes === undefined) return []
        if (scope === 'mailbox' && tamperNextMailboxGet) {
          tamperNextMailboxGet = false
          const forged = bytes.slice()
          forged[forged.length - 1] = (forged[forged.length - 1]! ^ 0xff) & 0xff
          return [{ id, bytes: forged }]
        }
        return [{ id, bytes }]
      })),
      async putFacts(scope, items, casPush) {
        let accepted = 0
        for (const item of items) {
          if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
          if (!facts[scope].has(item.id)) { facts[scope].set(item.id, item.bytes); accepted++ }
        }
        for (const node of casPush) cas.set(node.hash, node.bytes)
        return { accepted }
      },
      getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => cas.has(hash) ? [{ hash, bytes: cas.get(hash)! }] : [])),
    }
    const handler = createHttpSyncHandler({ store })

    // Fault-injecting fetch transport.
    let faultMode: 'ok' | '503' | 'network' | 'corrupt' | 'flaky' = 'ok'
    let reqCount = 0
    const faultyFetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      reqCount++
      if (faultMode === '503') return new Response('unavailable', { status: 503 })
      if (faultMode === 'network') throw new TypeError('simulated network disconnect')
      if (faultMode === 'corrupt') return new Response(new Uint8Array([0xff, 0x00, 0xfe]), { status: 200 })
      if (faultMode === 'flaky' && reqCount % 3 === 0) return new Response('transient 502', { status: 502 })
      return handler(new Request(input, init))
    }) as typeof fetch

    const sessA = await open(alice)
    const sessB = await open(bob)
    const sessC = await open(charlie)
    const linkA = connectHttpSync(sessA, { baseUrl: 'http://host', fetch: faultyFetch, intervalMs: 0, mode: 'always', pushDelayMs: 0 })
    const linkB = connectHttpSync(sessB, { baseUrl: 'http://host', fetch: faultyFetch, intervalMs: 0, mode: 'always', pushDelayMs: 0 })
    const linkC = connectHttpSync(sessC, { baseUrl: 'http://host', fetch: faultyFetch, intervalMs: 0, mode: 'always', pushDelayMs: 0 })
    try {
      const pendingTraceA: number[] = []
      linkA.onPendingDelivery(n => pendingTraceA.push(n))

      // Phase 1: Outage (503 & network disconnect) while Alice and Bob author locally.
      faultMode = '503'
      for (let i = 0; i < 4; i++) {
        const op = await sessA.command('set', { key: `a${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })
        expect((await op.materialized()).outcome).toBe('accepted')
      }
      expect(linkA.pendingDelivery).toBeGreaterThan(0)
      expect(pendingTraceA.some(n => n > 0)).toBe(true)
      await expect(linkA.synchronize()).rejects.toThrow()
      expect(linkA.pendingDelivery).toBeGreaterThan(0)

      faultMode = 'network'
      for (let i = 0; i < 4; i++) {
        const op = await sessB.command('set', { key: `b${i}`, value: 100 + i }, { authorTimestampMs: BigInt(1_000 + i * 2) })
        expect((await op.materialized()).outcome).toBe('accepted')
      }
      await expect(linkB.synchronize()).rejects.toThrow()
      expect(linkB.pendingDelivery).toBeGreaterThan(0)

      // Phase 2: Corrupted 200 payload must fail cleanly without dropping pendingDelivery.
      faultMode = 'corrupt'
      await expect(linkA.synchronize()).rejects.toThrow()
      expect(linkA.pendingDelivery).toBeGreaterThan(0)

      // Phase 3: Flaky reconnect storm with concurrent synchronize() calls.
      faultMode = 'flaky'
      for (let round = 0; round < 6; round++) {
        await Promise.allSettled([linkA.synchronize(), linkA.synchronize(), linkB.synchronize(), linkC.synchronize()])
      }

      // Phase 4: Tampered mailbox fact served to Charlie must be rejected without poisoning Charlie,
      // and subsequent clean sync must recover the genuine fact and converge all three peers!
      faultMode = 'ok'
      tamperNextMailboxGet = true
      await linkA.synchronize()
      await linkB.synchronize()
      await linkC.synchronize()
      // Second pass ensures any tampered/unpulled item & cross-peer facts are fully reconciled.
      const [resA, resB, resC] = await Promise.all([linkA.synchronize(), linkB.synchronize(), linkC.synchronize()])
      expect(resA.control.converged && resA.mailbox?.converged).toBe(true)
      expect(resB.control.converged && resB.mailbox?.converged).toBe(true)
      expect(resC.control.converged && resC.mailbox?.converged).toBe(true)
      // Final synchronize on A/B to pull any late cross-peer writes.
      await Promise.all([linkA.synchronize(), linkB.synchronize(), linkC.synchronize()])

      expect(linkA.pendingDelivery).toBe(0)
      expect(linkB.pendingDelivery).toBe(0)
      expect(sessB.revision().digest).toBe(sessA.revision().digest)
      expect(sessC.revision().digest).toBe(sessA.revision().digest)

      const valA = (await sessA.query('all', {})).value as Record<string, number>
      const valC = (await sessC.query('all', {})).value as Record<string, number>
      expect(valC).toEqual(valA)
      for (let i = 0; i < 4; i++) {
        expect(valA[`a${i}`]).toBe(i)
        expect(valA[`b${i}`]).toBe(100 + i)
      }
    } finally {
      linkA.close(); linkB.close(); linkC.close()
      await Promise.all([sessA.close(), sessB.close(), sessC.close()])
    }
  }, 45_000)
})

/** A sync-v3 host over in-memory maps. */
function memoryBlindStore(): BlindSyncStore {
  const facts: Record<HttpSyncEndpoint, Map<string, Uint8Array>> = { control: new Map(), mailbox: new Map() }
  const cas = new Map<string, Uint8Array>()
  return {
    listIds: scope => Promise.resolve([...facts[scope].keys()]),
    getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => {
      const bytes = facts[scope].get(id)
      return bytes === undefined ? [] : [{ id, bytes }]
    })),
    async putFacts(scope, items, casPush) {
      let accepted = 0
      for (const item of items) {
        if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
        if (!facts[scope].has(item.id)) { facts[scope].set(item.id, item.bytes); accepted++ }
      }
      for (const node of casPush) cas.set(node.hash, node.bytes)
      return { accepted }
    },
    getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => cas.has(hash) ? [{ hash, bytes: cas.get(hash)! }] : [])),
  }
}

/** `session` as a link sees it, with the materialization `ingestFacts` reports passed through `wrap`. */
function withMaterialization(session: ApplicationSession, wrap: (materialized: Promise<void>) => Promise<void>): ApplicationSession {
  return new Proxy(session, {
    get(target, key) {
      if (key === 'ingestFacts') {
        return async (...args: Parameters<ApplicationSession['ingestFacts']>) => {
          const ingested = await target.ingestFacts(...args)
          return { materialized: wrap(ingested.materialized) }
        }
      }
      const value: unknown = Reflect.get(target, key, target)
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

// A link round stores what it pulls and goes on; the session replays those facts in the
// background. `synchronize()` must still resolve only once every fact the link merged is
// materialized: a round whose control reconcile failed used to leave its concurrent mailbox
// reconcile running, which merged envelopes after the round had failed, and the next
// `synchronize()` (pulling nothing new) returned while they were still being replayed, so
// `revision()` read a stale state root (seen in the reconnect-storm test above under CPU load).
describe('HTTP sync link: synchronize() covers every fact the link merged', () => {
  const baseUrl = 'http://host'
  let charlie: Awaited<ReturnType<typeof makeMember>>
  let created: Awaited<ReturnType<typeof createLogGenesis>>
  let writer: ApplicationSession
  let hostFacts: BlindSyncStore
  let expectedDigest: string

  const openSession = async (m: Awaited<ReturnType<typeof makeMember>>) => createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    epochKeys: new Map([[0, created.epoch0Key!]]),
  })

  beforeAll(async () => {
    const alice = await makeMember()
    charlie = await makeMember()
    created = await createLogGenesis({
      creator: { publicKey: alice.identity.publicKey, wrapKey: alice.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: charlie.identity.publicKey, wrapKey: charlie.wrap.publicKey, reader: true, writer: false }],
      privateLog: true,
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv', initialState: {} } },
    })
    writer = await openSession(alice)
    for (let i = 0; i < 4; i++) await (await writer.command('set', { key: `k${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
    hostFacts = memoryBlindStore()
    const handler = createHttpSyncHandler({ store: hostFacts })
    const link = connectHttpSync(writer, { baseUrl, fetch: (input: string | URL | Request, init?: RequestInit) => handler(new Request(input, init)), intervalMs: 0, mode: 'always', pushDelayMs: 0 })
    try { await link.synchronize() } finally { link.close() }
    expect(link.pendingDelivery).toBe(0)
    expectedDigest = writer.revision().digest
    expect(writer.revision().orderLength).toBe(4)
  }, 30_000)
  afterAll(async () => { await writer?.close() })

  it('a round ends with its mailbox reconcile, and the next synchronize() waits for what the failed round merged', async () => {
    const handler = createHttpSyncHandler({ store: hostFacts })
    let mode: 'offline' | 'control-502' | 'ok' = 'offline'
    let releaseMailbox!: () => void
    const mailboxHeld = new Promise<void>(resolve => { releaseMailbox = resolve })
    const fetchC = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      if (mode === 'offline') throw new TypeError('offline')
      const request = new Request(input, init)
      if (mode === 'control-502') {
        if (new URL(request.url).pathname.endsWith('/sync/control')) {
          // The mailbox reconcile goes on only after the control round has failed.
          setTimeout(releaseMailbox, 50)
          return new Response('bad gateway', { status: 502 })
        }
        await mailboxHeld
      }
      return handler(request)
    }) as typeof fetch
    let releaseReplay!: () => void
    const replayHeld = new Promise<void>(resolve => { releaseReplay = resolve })
    const reader = await openSession(charlie)
    let link: HttpSyncLink | undefined
    try {
      link = connectHttpSync(withMaterialization(reader, materialized => materialized.then(() => replayHeld)), {
        baseUrl, fetch: fetchC, intervalMs: 0, mode: 'always', pushDelayMs: 0,
      })
      await expect(link.synchronize()).rejects.toThrow()
      expect(reader.factIds('private').size).toBe(0)

      // 1. The control reconcile fails while the mailbox reconcile is still pulling: the round
      // (and synchronize()) fails only once the mailbox reconcile has merged what it pulled.
      mode = 'control-502'
      await expect(link.synchronize()).rejects.toThrow('502')
      expect(reader.factIds('private').size).toBe(4)

      // 2. The next round pulls nothing new; synchronize() still waits for the replay of the
      // envelopes the failed round merged.
      mode = 'ok'
      const done = link.synchronize().then(() => 'resolved' as const)
      const window = new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), 250))
      expect(await Promise.race([done, window])).toBe('pending')
      releaseReplay()
      expect(await done).toBe('resolved')
      expect(reader.revision().orderLength).toBe(4)
      expect(reader.revision().digest).toBe(expectedDigest)
    } finally {
      link?.close()
      await reader.close()
    }
  }, 30_000)

  it('fast-check: under any fault schedule and any order of responses and replays, a clean synchronize() leaves revision() converged without a read', async () => {
    const fault = fc.constantFrom('ok', 'ok', '502', 'network', '503')
    await fc.assert(
      fc.asyncProperty(fc.scheduler(), fc.array(fault, { minLength: 1, maxLength: 12 }), fc.integer({ min: 1, max: 4 }), async (s, faults, concurrent) => {
        const handler = createHttpSyncHandler({ store: hostFacts })
        let next = 0, clean = false
        const fetchC = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
          const request = new Request(input, init)
          const kind = clean ? 'ok' : faults[next++ % faults.length]!
          // The scheduler decides when (and so in which order) each request is answered.
          await s.schedule(Promise.resolve(), `${kind} ${new URL(request.url).pathname}`)
          if (kind === 'network') throw new TypeError('simulated network disconnect')
          if (kind === '502' || kind === '503') return new Response('unavailable', { status: Number(kind) })
          return handler(request)
        }) as typeof fetch
        const reader = await openSession(charlie)
        let link: HttpSyncLink | undefined
        const held: (() => void)[] = []
        try {
          // Each merged batch's replay is reported done as late as possible: only once no request
          // is waiting and the link has stayed idle for a few turns. `replaying` counts the
          // replays the link was told about that are not reported done yet.
          let replaying = 0
          link = connectHttpSync(withMaterialization(reader, materialized => {
            replaying++
            return materialized.then(() => new Promise<void>(resolve => held.push(resolve))).finally(() => { replaying-- })
          }), { baseUrl, fetch: fetchC, intervalMs: 0, mode: 'always', pushDelayMs: 0 })
          const drive = async <T>(work: Promise<T>): Promise<T> => {
            let settled = false, idle = 0
            work.then(() => { settled = true }, () => { settled = true })
            while (!settled) {
              if (s.count() > 0) { idle = 0; await s.waitOne(); continue }
              if (held.length > 0 && ++idle > 8) { idle = 0; held.shift()!(); continue }
              await new Promise<void>(resolve => setImmediate(resolve))
            }
            return work
          }
          await drive(Promise.allSettled(Array.from({ length: concurrent }, () => link!.synchronize())))
          clean = true
          // Every replay the link was told about is done when synchronize() resolves.
          expect(await drive(link.synchronize().then(() => replaying))).toBe(0)
          expect(reader.factIds('private').size).toBe(4)
          expect(reader.revision().digest).toBe(expectedDigest)
        } finally {
          link?.close()
          for (const release of held.splice(0)) release()
          await s.waitAll().catch(() => undefined)
          await reader.close()
        }
      }),
      { numRuns: 12, seed: 9013 },
    )
  }, 120_000)
})
