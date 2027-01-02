import { readFileSync } from 'node:fs'
import { bytesToHex, concatBytes, encodeCanonicalCbor, sha256Sync, utf8, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { draftParts, encodeEntry, encodeKernelCbor, entryId, entryRoot, sealEntries } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { CHRONOLOG_PROTOCOL, CHRONOLOG_RUNTIME_INFO, PROTOCOL_MISMATCH_CLOSE } from '@chronolog/protocol'
import { afterEach, expect, it, vi } from 'vitest'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { ANCHOR_QUORUM_PROGRAM } from './finality-anchor-quorum.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, LOG_OWNER_PROTOCOL, serveLogApplication } from './log-owner.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { decodeLogValue } from './log-wire.js'
import { LogStoreKeys, decodeRecord, encodeRecord } from './log-session-storage.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

/**
 * Two builds understand each other or say that they do not (`CHRONOLOG_PROTOCOL`): over HTTP, over the signal stream, between a tab and its Worker,
 * and in both stores. Nothing written by another build is read, or taken for something missing.
 */

const cleanups: (() => unknown)[] = []
afterEach(async () => { for (const close of cleanups.splice(0).reverse()) await close() })

/** What two builds have to agree on, as recorded for one number. */
const RECORDED = { protocol: 17, digest: 'b2f5682de9e6e6c14747e7c5e93727c9dc1bdf8762c240b40123cdb0bf0e27a4' }

it('has another number once anything two builds must agree on is another', () => {
  const seed = new Uint8Array(32).fill(7)
  const file = (path: string) => sha256Sync(readFileSync(new URL(`../../../${path}`, import.meta.url)))
  const key = { signingSeed: seed, publicKey: mldsa65PublicKeyFromSeedSync(seed) }
  // Nothing in it may be random but its signature
  const head = { log: new Uint8Array(32).fill(0xaa), domain: '/', by: principalIdSync(key.publicKey), at: 1000 }, parts = draftParts({ request: { id: 'one' }, commands: [{ topic: 'notes', command: 'add', input: { text: 'hello', n: 1 } }], notes: [{ relation: 'n', value: 1 }] }, seed)
  const [seal] = sealEntries([entryId(head, entryRoot(seed, parts))], seed), entry = { head, seed, parts, seal: seal! }
  const digest = bytesToHex(sha256Sync(concatBytes(
    file('packages/state-tree/vectors/tree-v1.json'),
    file('packages/kernel/vectors/genesis-v1.json'),
    file('packages/peer-session/vectors/statements-v1.json'),
    file('test/fixtures/sequence/headers.json'),
    file('test/fixtures/sequence/rules-age.json'),
    // A signature has random bytes in it, so what counts is all but them
    encodeEntry({ ...entry, seal: { ...entry.seal, signatures: entry.seal.signatures.map(s => new Uint8Array(s.length)) } }),
    encodeCanonicalCbor([SEQUENCE_PROGRAM.ref, ANCHOR_QUORUM_PROGRAM.ref]),
    utf8(JSON.stringify(CHRONOLOG_RUNTIME_INFO.runtime)),
  )))
  // Once a release has gone out with this number, a new digest needs a new number too. Before that, only the digest
  expect({ protocol: CHRONOLOG_PROTOCOL, digest }).toEqual(RECORDED)
})

it('a service refuses every request that names another number or none, before it reads anything of it', async () => {
  const call = vi.fn(async () => ({}))
  const handler = createLogServiceHandler({ call })
  for (const query of ['', `?protocol=${CHRONOLOG_PROTOCOL - 1}`, `?protocol=${CHRONOLOG_PROTOCOL + 1}`, '?protocol=x', `?protocol=${CHRONOLOG_PROTOCOL}.0`]) {
    for (const init of [{ method: 'GET' }, { method: 'POST', body: 'not even a request' }]) {
      const answer = (await handler(new Request(`http://service.test/log/boot${query}`, init)))!
      expect([query, answer.status]).toEqual([query, 409])
      expect((decodeLogValue(new Uint8Array(await answer.arrayBuffer())) as { error: string }).error).toMatch(new RegExp(`^PROTOCOL_MISMATCH: this build speaks protocol ${CHRONOLOG_PROTOCOL} `, 'u'))
    }
  }
  expect(call).not.toHaveBeenCalled()
})

it('a session tells of a service that changed its number, opens no stream to it again, and goes on once they agree', async () => {
  const host = openLogServiceHost({ origins: ['http://service.test'], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const handler = createLogServiceHandler(host)
  let theirs = false
  const sockets: EventTarget[] = []
  /** A stream that stays unanswered until the test closes it. */
  class Silent extends EventTarget {
    readyState = 0
    constructor(url: string) {
      super()
      sockets.push(this)
      expect(new URL(url).searchParams.get('protocol')).toBe(String(CHRONOLOG_PROTOCOL))
    }
    send() {}
    close() {}
  }
  const client = connectLogService('http://service.test/log', {
    signals: Silent as unknown as typeof WebSocket,
    fetch: async (url, init) => (await handler(new Request(theirs ? url.replace(`protocol=${CHRONOLOG_PROTOCOL}`, 'protocol=99') : url, init)))!,
  })
  const owner = createLogIdentity()
  const genesis = await createLog(client, { creator: owner })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host: client, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  cleanups.push(() => app.close())
  await app.sync()
  expect(app.status.syncError).toBeNull()
  app.presence.start()
  await vi.waitFor(() => expect(sockets).toHaveLength(1))
  theirs = true
  sockets[0]!.dispatchEvent(Object.assign(new Event('close'), { code: PROTOCOL_MISMATCH_CLOSE, reason: 'PROTOCOL_MISMATCH' }))
  await vi.waitFor(() => expect(app.status.syncError).toMatch(/^PROTOCOL_MISMATCH/u))
  await app.sync().catch(() => undefined)
  expect(app.status.syncError).toMatch(/^PROTOCOL_MISMATCH/u)
  // Longer than a dropped stream waits before the next one
  await new Promise(resolve => setTimeout(resolve, 2_500))
  expect(sockets).toHaveLength(1)
  theirs = false
  await app.sync()
  expect(app.status.syncError).toBeNull()
  await vi.waitFor(() => expect(sockets).toHaveLength(2), { timeout: 10_000 })
})

it('neither store reads a log that another build wrote, or takes it for a missing one', async () => {
  const kept = new MemoryBytesStore(), device = new MemoryBytesStore()
  const identity = createLogIdentity(), owner = createLogIdentity()
  const host = new LogService({ identity, store: kept })
  const genesis = await createLog(host, { creator: owner })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: device, syncIntervalMs: 0 })
  await app.sync()
  await app.close()
  // Another build's service store
  const key = LogStoreKeys.meta(genesis.logId)
  const meta = decodeRecord<{ protocol?: number }>((await kept.get(key))!)
  expect(meta.protocol).toBe(CHRONOLOG_PROTOCOL)
  for (const protocol of [CHRONOLOG_PROTOCOL + 1, undefined]) {
    await kept.put(key, encodeRecord({ ...meta, protocol }))
    const later = new LogService({ identity, store: kept })
    await expect(later.boot({ logId: genesis.logId })).rejects.toThrow(/^PROTOCOL_MISMATCH/u)
    expect((await kept.get(key))!).toEqual(encodeRecord({ ...meta, protocol }))
  }
  await kept.put(key, encodeRecord(meta))
  // Another build's session store
  const own = [...(await listed(device))].find(k => k.endsWith('/g'))!
  await device.put(own, encodeKernelCbor({ protocol: CHRONOLOG_PROTOCOL + 1, genesis: 'whatever it keeps' }))
  await expect(LogApplicationSession.open({ genesis, identity: owner, host: new LogService({ identity, store: kept }), store: device, syncIntervalMs: 0 })).rejects.toThrow(/^PROTOCOL_MISMATCH/u)
})

async function listed(store: MemoryBytesStore): Promise<string[]> {
  const keys: string[] = []
  for await (const e of store.iteratePrefix('')) keys.push(e.key)
  return keys
}

it('a tab and the owner it talks to say so when they come from different builds, instead of waiting', async () => {
  const answered = new MessageChannel()
  cleanups.push(() => { answered.port1.close(); answered.port2.close() })
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  cleanups.push(() => app.close(), serveLogApplication(app, answered.port1))
  // The owner also tells what changes in the log meanwhile
  const reply = new Promise(resolve => { answered.port2.onmessage = event => { if ((event.data as { id?: number }).id === 1) resolve(event.data) } })
  answered.port2.postMessage({ protocol: `chronolog/log-owner/${CHRONOLOG_PROTOCOL - 1}`, id: 1, method: 'snapshot', args: [] })
  expect(await reply).toMatchObject({ protocol: LOG_OWNER_PROTOCOL, id: 1, ok: false, code: 'PROTOCOL_MISMATCH' })
  const asked = new MessageChannel()
  cleanups.push(() => { asked.port1.close(); asked.port2.close() })
  asked.port1.onmessage = event => { asked.port1.postMessage({ ...(event.data as object), protocol: `chronolog/log-owner/${CHRONOLOG_PROTOCOL + 1}`, ok: true }) }
  await expect(connectLogApplication(asked.port2)).rejects.toMatchObject({ code: 'PROTOCOL_MISMATCH' })
})
