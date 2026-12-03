import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { decodeEncryptedEnvelope, decodeLogGenesis, decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { encodeFactPack, factPackHash, FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts, type PackedEnvelope } from './fact-packs.js'
import { createApplicationSession } from './runtime.js'
import { openSnapshotBundle, type SnapshotBundleHeader } from './snapshot-codec.js'

interface SavedEntry { readonly key: string; readonly value: string }
const base = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/legacy-store/pq650-shared-store.json.gz', import.meta.url))).toString()) as {
  readonly entriesSha256: string; readonly entries: readonly SavedEntry[]; readonly logs: readonly { readonly logId: string }[]
}
const delta = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/legacy-store/pq650-stale-cache-delta.json.gz', import.meta.url))).toString()) as {
  readonly source: string; readonly baseEntriesSha256: string; readonly changesSha256: string
  readonly logId: string; readonly moduleHash: string; readonly currentCache: string
  readonly changes: readonly SavedEntry[]; readonly deleted: readonly string[]
}
const bytes = (value: string): Uint8Array => Uint8Array.from(Buffer.from(value, 'base64'))
const prefix = `v2/${delta.logId}/`, receiptKey = `peer-session/legacy-cas-scopes/v1/log/${delta.logId}`

async function saved(): Promise<{ readonly store: MemoryBytesStore; readonly header: SnapshotBundleHeader }> {
  const store = new MemoryBytesStore()
  await store.putMany(base.entries.map(entry => ({ key: entry.key, value: bytes(entry.value) })))
  for (const key of delta.deleted) await store.delete(key)
  await store.putMany(delta.changes.map(entry => ({ key: entry.key, value: bytes(entry.value) })))
  const genesis = decodeLogGenesis((await store.get(prefix + 'genesis'))!)
  const opened = await openSnapshotBundle((await store.get(prefix + 'materialized-cache'))!, delta.logId, genesis.privateLog, () => undefined)
  expect(opened).not.toBeNull()
  return { store, header: opened!.header }
}

async function removeOtherUncovered(store: MemoryBytesStore, header: SnapshotBundleHeader, keep: string | null): Promise<void> {
  const ops = new Set(header.ops.ids), envelopes = new Set(header.envelopes.ids)
  for (const key of await store.keys(prefix)) {
    const match = /^(public-op|enc-env|local-pending)\/([0-9a-f]{64})$/u.exec(key.slice(prefix.length))
    if (match !== null && match[1] !== keep && !(match[1] === 'enc-env' ? envelopes : ops).has(match[2]!)) await store.delete(key)
  }
}

async function expectStale(store: MemoryBytesStore): Promise<void> {
  await expect(createApplicationSession({ device: await openApplicationDevice({ store }), logId: delta.logId, autoGc: false }))
    .rejects.toThrow('SESSION_LEGACY_CACHE_STALE')
  const receipt = decodeCanonicalCbor((await store.get(receiptKey))!, DEFAULT_DECODE_LIMITS)
  expect(Array.isArray(receipt) && receipt.at(-1)).toBe('SESSION_LEGACY_CACHE_STALE')
  expect(await new ContentAddressedStore({ store, scope: delta.logId }).get(delta.moduleHash, 'private')).toBeNull()
  expect(await new ContentAddressedStore({ store }).get(delta.moduleHash, 'private')).not.toBeNull()
}

describe('saved current-suite legacy facts newer than the own signed cache', () => {
  it('freezes an explicit diagnostic before granting a partial state, while preserving other logs', async () => {
    expect(delta.source).toBe('650ceada0a63fa8d6626f7423e6c1a057294e152')
    expect(delta.baseEntriesSha256).toBe(base.entriesSha256)
    expect(createHash('sha256').update(JSON.stringify([delta.changes, delta.deleted])).digest('hex')).toBe(delta.changesSha256)
    const { store, header } = await saved()
    expect(header.ops.count).toBe(19)
    expect((await store.keys(prefix + 'enc-env/')).length).toBeGreaterThan(header.envelopes.count)
    await expectStale(store)
    // Neither a later complete cache nor removal of the local completion hint changes the
    // immutable migration selection; automatic retries must not widen private authority.
    await store.put(prefix + 'materialized-cache', bytes(delta.currentCache))
    await store.delete(receiptKey)
    await expectStale(store)
    const other = await createApplicationSession({ device: await openApplicationDevice({ store }), logId: base.logs[1]!.logId, autoGc: false })
    try { expect(other.missingCasDependencies()).toEqual([]) } finally { await other.close() }
  })

  it.each(['public-op', 'enc-env', 'local-pending'])('checks actual uncovered %s journal records independently', async kind => {
    const { store, header } = await saved()
    await removeOtherUncovered(store, header, kind)
    await expectStale(store)
  })

  it('checks immutable packed envelope bytes instead of trusting an index claim that the op is covered', async () => {
    const { store, header } = await saved()
    const key = (await store.keys(prefix + 'local-pending/')).find(value => !header.ops.ids.includes(value.slice((prefix + 'local-pending/').length)))!
    const pending = decodeCanonicalCbor((await store.get(key))!, DEFAULT_DECODE_LIMITS) as readonly unknown[]
    const { core, opId } = await verifySignedOperation(decodeSignedOperation(pending[1] as Uint8Array))
    const digest = bytesToHex(pending[2] as Uint8Array), raw = (await store.get(prefix + 'enc-env/' + digest))!
    const envelope = decodeEncryptedEnvelope(raw)
    const record: PackedEnvelope = { raw, digest, opId: bytesToHex(opId), logId: core.logId, author: core.author,
      authorTimestampMs: core.authorTimestampMs, operationId: core.operationId, group: envelope.group ?? 'default', epoch: envelope.epoch }
    const pack = encodeFactPack([record]), hash = factPackHash(pack)
    await removeOtherUncovered(store, header, null)
    await store.put(FACT_PACK_PREFIX + hash, pack)
    await store.put(prefix + FACT_PACKS_KEY, PackedFacts.empty().with([hash], [[{ ...record, opId: header.ops.ids[0]! }]]).encode())
    expect((await store.keys(prefix + 'enc-env/')).length).toBe(header.envelopes.count)
    await expectStale(store)
  })
})
