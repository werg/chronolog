import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { decodeLogGenesis, genesisLogId, type JsonValue } from '@chronolog/protocol'
import {
  ContentAddressedStore, hashCasNode, MemoryBytesStore,
  type BytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions,
} from '@chronolog/records'
import { decodePrivateCasEnvelope } from '../../records/src/private-cas-envelope.js'
import type { ContentReference } from './content.js'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { openSnapshotBundle } from './snapshot-codec.js'

interface LegacyLog {
  readonly label: string
  readonly logId: string
  readonly moduleHash: string
  readonly sharedModuleHash: string
  readonly modernModuleHash: string
  readonly expected: Readonly<Record<string, JsonValue>>
  readonly content: ContentReference
  readonly contentText: string
}
interface LegacyFixture {
  readonly source: string
  readonly entriesSha256: string
  readonly logs: readonly LegacyLog[]
  readonly unknownHash: string
  readonly publicPointer: string
  readonly entries: readonly { readonly key: string; readonly value: string }[]
}

// Actual old-package output, including synthetic device keys and signed local caches. It must
// never be recreated using current production code: that would erase the upgrade regression.
const fixture = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/legacy-store/pq650-shared-store.json.gz', import.meta.url))).toString()) as LegacyFixture
const classicalFixture = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/legacy-store/ce8-shared-store.json.gz', import.meta.url))).toString()) as LegacyFixture
const closes = new Set<ApplicationSession>()
afterEach(async () => { for (const session of closes) await session.close(); closes.clear() })

async function savedStore<T extends MemoryBytesStore>(store: T): Promise<T> {
  await store.putMany(fixture.entries.map(({ key, value }) => ({ key, value: Uint8Array.from(Buffer.from(value, 'base64')) })))
  return store
}
async function openSaved(store: MemoryBytesStore, log: LegacyLog): Promise<ApplicationSession> {
  const session = await createApplicationSession({ device: await openApplicationDevice({ store }), logId: log.logId, autoGc: false })
  closes.add(session)
  return session
}
async function expectSavedData(session: ApplicationSession, log: LegacyLog): Promise<void> {
  const savedCache = fixture.entries.find(entry => entry.key === `v2/${log.logId}/materialized-cache`)!
  const old = await openSnapshotBundle(Uint8Array.from(Buffer.from(savedCache.value, 'base64')), log.logId, true, () => undefined)
  expect(old).not.toBeNull()
  expect(session.revision().stateRoot).toBe(old!.cache.stateRoot)
  expect(session.revision().historyDigest).toBe(old!.cache.historyDigest)
  for (const [topic, expected] of Object.entries(log.expected)) expect((await session.query(topic)).value).toEqual(expected)
  expect(new TextDecoder().decode((await session.content.get(log.content))!)).toBe(log.contentText)
  expect(session.missingCasDependencies()).toEqual([])
  for (const hash of [log.moduleHash, log.modernModuleHash, log.sharedModuleHash]) expect(await session.cas.get(hash, 'private')).not.toBeNull()
}
async function close(session: ApplicationSession): Promise<void> {
  await session.close()
  closes.delete(session)
}

describe('saved pre-cutover identities', () => {
  it.each([false, true])('rejects the real Ed25519 device without replacing or modifying any saved bytes (create=%s)', async create => {
    expect(classicalFixture.source).toBe('ce8f010b514f5fbcc69fa7e05a716e8c15d22427')
    expect(createHash('sha256').update(JSON.stringify(classicalFixture.entries)).digest('hex')).toBe(classicalFixture.entriesSha256)
    const store = new MemoryBytesStore()
    await store.putMany(classicalFixture.entries.map(({ key, value }) => ({ key, value: Uint8Array.from(Buffer.from(value, 'base64')) })))
    const before = await store.entries()
    await expect(openApplicationDevice({ store, ...(create ? { create: true as const } : {}) })).rejects.toThrow('APPLICATION_DEVICE_INVALID')
    expect(await store.entries()).toEqual(before)
    expect(await store.keys('cas-retention/')).toEqual([])
  })

  it('does not rebind a saved classical data store to a newly created post-quantum device', async () => {
    const store = new MemoryBytesStore()
    await store.putMany(classicalFixture.entries.map(({ key, value }) => ({ key, value: Uint8Array.from(Buffer.from(value, 'base64')) })))
    const before = await store.entries()
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true,
      openStorage: () => ({ store, close() {} }),
    })
    try { await expect(device.openStorage()).rejects.toThrow('APPLICATION_DATA_STORAGE_BINDING_INVALID') }
    finally { await device.close() }
    expect(await store.entries()).toEqual(before)
  })
})

describe('saved stores written by 650ceada', () => {
  it('contains authentic pre-grant bytes and two independently signed, folded local caches', async () => {
    expect(fixture.source).toBe('650ceada0a63fa8d6626f7423e6c1a057294e152')
    expect(createHash('sha256').update(JSON.stringify(fixture.entries)).digest('hex')).toBe(fixture.entriesSha256)
    const store = await savedStore(new MemoryBytesStore()), device = await openApplicationDevice({ store })
    try {
      expect(await store.keys('cas-retention/')).toEqual([])
      for (const { key, value } of await store.entries()) if (key.startsWith('cas/')) {
        expect(hashCasNode(value)).toBe(key.split('/').at(-1))
        if (key.startsWith('cas/priv/')) expect(value[0]).toBe(0x82)
      }
      for (const log of fixture.logs) {
        const genesisBytes = (await store.get(`v2/${log.logId}/genesis`))!
        expect(bytesToHex(genesisLogId(genesisBytes))).toBe(log.logId)
        const genesis = decodeLogGenesis(genesisBytes)
        const opened = await openSnapshotBundle((await store.get(`v2/${log.logId}/materialized-cache`))!, log.logId, genesis.privateLog, () => undefined)
        expect(opened?.header.sealer).toBe(device.identity.publicKey)
        expect(opened?.header.scope).toBe('state')
        expect(opened?.cache.archivedCount).toBeGreaterThan(0)
        expect(opened?.cache.checkpoints?.length).toBeGreaterThan(0)
        expect(opened?.casNodes).toEqual([])
      }
    } finally { await device.close() }
  })

  it('reopens both existing logs without resupplying nodes, preserves isolation and survives collection', async () => {
    const store = await savedStore(new MemoryBytesStore())
    const [alpha, beta] = fixture.logs as readonly [LegacyLog, LegacyLog]
    const first = await openSaved(store, alpha), second = await openSaved(store, beta)
    await expectSavedData(first, alpha)
    await expectSavedData(second, beta)
    for (const [reader, other] of [[first, beta], [second, alpha]] as const) {
      expect(await reader.cas.get(other.moduleHash, 'private')).toBeNull()
      expect(await reader.cas.get(other.modernModuleHash, 'private')).toBeNull()
      expect(await reader.cas.get(fixture.unknownHash, 'private')).toBeNull()
    }
    await first.collectGarbage()
    expect(await new ContentAddressedStore({ store }).get(fixture.unknownHash, 'private')).not.toBeNull()
    await close(first)
    await close(second)
    for (const log of fixture.logs) {
      const session = await openSaved(store, log)
      await expectSavedData(session, log)
      const operation = await session.submit({ updates: [{ topic: 'legacy', input: { text: `${log.label} after upgrade` } }] })
      expect((await operation.materialized({ timeoutMs: 3000 })).outcome).toBe('accepted')
      expect((await session.query('legacy')).value).toMatchObject({ text: `${log.label} after upgrade` })
      await close(session)
    }
  })

  it('does not enroll a supplied new genesis, hash, application alias or public link as legacy ownership', async () => {
    const store = await savedStore(new MemoryBytesStore()), owner = await openApplicationDevice({ store })
    const [alpha, beta] = fixture.logs as readonly [LegacyLog, LegacyLog]
    const origin = await createLogGenesis({
      privateLog: true, creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey },
      imports: { 'app/probe': `import { get } from 'chronolog:cas'; export default { query(_state, input) { return JSON.parse(get(input.ref)); } };` },
      topics: { probe: { module: 'app/probe', initialState: { claimed: `cas:sha256-${alpha.moduleHash}`, pointer: `cas:sha256-${fixture.publicPointer}` } } },
    })
    // The first new-version open is a brand-new log. Its supplied origin must be excluded from
    // the frozen set of saved legacy evidence even though it deliberately names old hashes.
    const newcomer = await createApplicationSession({ device: owner, genesis: origin.genesisBytes, casNodes: origin.casNodes,
      epochKeys: new Map([[0, origin.epoch0Key!]]), applicationId: alpha.logId, autoGc: false })
    closes.add(newcomer)
    const forbidden = [alpha.moduleHash, beta.moduleHash, alpha.modernModuleHash, beta.modernModuleHash, fixture.unknownHash]
    for (const hash of forbidden) {
      expect(await newcomer.cas.get(hash, 'private')).toBeNull()
      await expect(newcomer.query('probe', { ref: `cas:sha256-${hash}` })).rejects.toMatchObject({ name: 'MissingDependencyError', hash })
    }
    expect((await newcomer.cas.get(fixture.publicPointer, 'public'))?.links).toContain(alpha.moduleHash)
    expect(await newcomer.exportCasNodes(forbidden, true, { subgraph: true })).toEqual([])
    const wrapped = await newcomer.cas.put(utf8('new private pointer'), forbidden)
    expect((await newcomer.cas.get(wrapped, 'private'))?.links).toEqual([...forbidden].sort())
    expect(await newcomer.cas.get(alpha.moduleHash, 'private')).toBeNull()
    await newcomer.collectGarbage()
    await close(newcomer)
    for (const log of fixture.logs) await expectSavedData(await openSaved(store, log), log)
  })

  it('exports unfaulted private code and folded history after an implicit open through an entries-only adapter', async () => {
    const backing = await savedStore(new MemoryBytesStore())
    const store: BytesStore = {
      legacyCasUpgradeSafe: backing.legacyCasUpgradeSafe,
      get: key => backing.get(key), put: (key, value) => backing.put(key, value),
      entries: () => backing.entries(),
      conditionalBatch: (condition, changes, options) => backing.conditionalBatch(condition, changes, options),
      compareAndSwap: (key, expected, next, options) => backing.compareAndSwap(key, expected, next, options),
    }
    const session = await createApplicationSession({ device: await openApplicationDevice({ store }), autoGc: false })
    closes.add(session)
    const log = fixture.logs.find(candidate => candidate.logId === session.logId)!
    const other = fixture.logs.find(candidate => candidate.logId !== session.logId)!
    const savedCache = fixture.entries.find(entry => entry.key === `v2/${log.logId}/materialized-cache`)!
    const old = (await openSnapshotBundle(Uint8Array.from(Buffer.from(savedCache.value, 'base64')), log.logId, true, () => undefined))!
    const expected = [log.moduleHash, log.modernModuleHash, log.sharedModuleHash,
      ...(old.cache.archive ?? []), ...(old.cache.checkpoints ?? []).map(checkpoint => checkpoint.hash)]
    // Export first: application queries must not accidentally warm the missing grants and
    // conceal stale raw entries captured before migration wrapped the physical bodies.
    const exported = await session.exportFacts({ includePrivateCas: true })
    const privateHashes = new Set(exported.casNodes.filter(node => node.partition === 'private').map(node => node.hash))
    for (const hash of expected) expect(privateHashes.has(hash), hash).toBe(true)
    for (const hash of [other.moduleHash, other.modernModuleHash, fixture.unknownHash]) expect(privateHashes.has(hash), hash).toBe(false)
    await expectSavedData(session, log)
  })

  it.each([1, 3, 7])('resumes from durable migration writes after lost acknowledgement %i', async interruptedCommit => {
    class LostAcknowledgementStore extends MemoryBytesStore {
      remaining = interruptedCommit
      interrupted = false
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        const committed = await super.conditionalBatch(condition, changes, options)
        if (committed && !this.interrupted && changes.some(change => change.key.startsWith('cas-retention/') || change.key.startsWith('cas/'))) {
          if (--this.remaining === 0) { this.interrupted = true; throw new Error('TEST_LOST_MIGRATION_ACK') }
        }
        return committed
      }
    }
    const store = await savedStore(new LostAcknowledgementStore())
    try { await close(await openSaved(store, fixture.logs[0]!)) }
    catch (error) { expect((error as Error).message).toContain('TEST_LOST_MIGRATION_ACK') }
    expect(store.interrupted).toBe(true)
    for (const log of fixture.logs) await expectSavedData(await openSaved(store, log), log)
    expect(await new ContentAddressedStore({ store }).get(fixture.unknownHash, 'private')).not.toBeNull()
  })

  it.each(['missing', 'invalid'] as const)('diagnoses a %s historical own cache without losing original CAS bodies', async mode => {
    const store = await savedStore(new MemoryBytesStore()), log = fixture.logs[0]!, key = `v2/${log.logId}/materialized-cache`
    const originalCache = (await store.get(key))!
    if (mode === 'missing') await store.delete(key)
    else {
      const bytes = (await store.get(key))!
      bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1
      await store.put(key, bytes)
    }
    await expect(openSaved(store, log)).rejects.toThrow(mode === 'missing' ? 'SESSION_LEGACY_CACHE_REQUIRED' : 'SESSION_LEGACY_CACHE_INVALID')
    await store.put(key, originalCache)
    // Restoring or supplying evidence after selection cannot widen the frozen migration.
    await expect(openSaved(store, log)).rejects.toThrow(mode === 'missing' ? 'SESSION_LEGACY_CACHE_REQUIRED' : 'SESSION_LEGACY_CACHE_INVALID')
    expect(await new ContentAddressedStore({ store, scope: log.logId }).get(log.moduleHash, 'private')).toBeNull()
    for (const { key: name, value } of fixture.entries.filter(entry => entry.key.startsWith('cas/'))) {
      const stored = await store.get(name)
      expect(stored, name).not.toBeNull()
      const body = name.startsWith('cas/priv/') ? decodePrivateCasEnvelope(stored!, { maxBodyBytes: 4 * 1024 * 1024 + 65_536 }).body : stored
      expect(body, name).toEqual(Uint8Array.from(Buffer.from(value, 'base64')))
    }
    // A diagnostic for one legacy log must not hide another valid log on the same device.
    await expectSavedData(await openSaved(store, fixture.logs[1]!), fixture.logs[1]!)
  })

  it('requires exclusion of old writers independently of real atomic batch support', async () => {
    const store = await savedStore(new MemoryBytesStore())
    const unsafe: BytesStore = {
      get: key => store.get(key), put: (key, value) => store.put(key, value),
      keys: prefix => store.keys(prefix), entries: () => store.entries(),
      conditionalBatch: (condition, changes, options) => store.conditionalBatch(condition, changes, options),
      compareAndSwap: (key, expected, next, options) => store.compareAndSwap(key, expected, next, options),
    }
    const device = await openApplicationDevice({ store, openStorage: async () => ({ store: unsafe, close() {} }) })
    await expect(createApplicationSession({ device, logId: fixture.logs[0]!.logId }).then(session => {
      closes.add(session)
      return session
    })).rejects.toThrow('SESSION_LEGACY_STORE_EXCLUSIVE_REQUIRED')
  })
})
