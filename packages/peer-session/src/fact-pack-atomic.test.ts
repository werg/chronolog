import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { createSigningIdentity } from '@chronolog/authority'
import { encryptEpochPayload } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore, type BytesStore, type BytesStoreWriteOptions } from '@chronolog/records'
import { decodeOperationCore, encodeEncryptedEnvelope, encodeSignedOperation, encryptedEnvelopeDigest, envelopeAad, operationIdDigest, signOperationCore } from '@chronolog/protocol'
import { FactStore } from './fact-store.js'
import { FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts } from './fact-packs.js'

function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(r => { resolve = r })
  return { promise, resolve }
}

/** Independent adapters model distinct tabs over the same atomic storage backend. */
function adapter(store: MemoryBytesStore, overrides: Partial<BytesStore> = {}): BytesStore {
  return {
    get: key => store.get(key), put: (key, bytes) => store.put(key, bytes),
    compareAndSwap: (key, expected, next, options) => store.compareAndSwap(key, expected, next, options),
    conditionalBatch: (condition, changes, options) => store.conditionalBatch(condition, changes, options),
    delete: key => store.delete(key), deleteMany: keys => store.deleteMany(keys),
    putMany: entries => store.putMany(entries), keys: prefix => store.keys(prefix),
    latestChangeSeq: () => store.latestChangeSeq(), readChangesSince: seq => store.readChangesSince(seq),
    ...overrides,
  }
}

async function fixture(count = 4) {
  const identity = await createSigningIdentity(), logId = 'ac'.repeat(32)
  const logBytes = hexToBytes(logId), author = hexToBytes(identity.publicKey), key = crypto.getRandomValues(new Uint8Array(32))
  const prefix = `v2/${logId}`, indexKey = `${prefix}/${FACT_PACKS_KEY}`
  const records = await Promise.all(Array.from({ length: count }, async (_, i) => {
    const signed = await signOperationCore({
      version: 1, logId: logBytes, author, authorTimestampMs: BigInt(i + 1), operationId: `operation-${i}`,
      nonce: new Uint8Array(16).fill(i), visibility: 'encrypted', encryptionContext: { group: 'default', epoch: 0 },
      updates: [{ topic: 'counter', input: i }],
    }, identity.privateKey)
    const opId = operationIdDigest(signed.coreBytes)
    const encrypted = await encryptEpochPayload(key, 0n, encodeSignedOperation(signed), envelopeAad(logBytes, opId, author, 'default'))
    const raw = encodeEncryptedEnvelope({ version: 1, logId: logBytes, opId, author, epoch: 0, nonce: encrypted.nonce, ciphertext: encrypted.ciphertext })
    return { opId: bytesToHex(opId), digest: bytesToHex(encryptedEnvelopeDigest(raw)), raw, signed }
  }))
  const open = async (store: BytesStore, selected: readonly number[] = []) => {
    const facts = new FactStore({ store, prefix, logId, applicationId: logId, identity, storageId: 'local', maxOperations: 100, packOps: 2 })
    await facts.ingest({ publicOps: [], encryptedEnvelopes: selected.map(i => records[i]!.raw), casNodes: [], retentions: [], evidence: [] }, 'peer', () => true)
    await facts.decryptPending(() => [key])
    facts.clearDelta()
    return facts
  }
  return { records, prefix, indexKey, open }
}

describe('atomic fact-pack publication', () => {
  it.each([false, true])('unions stale equal-length writers, including overlapping facts (overlap=%s)', async overlap => {
    const f = await fixture(), store = new MemoryBytesStore(), ready = deferred()
    let arrived = 0, failed = 0
    const published: Uint8Array[] = []
    const racing = adapter(store, {
      compareAndSwap: async (key, expected, next, options) => {
        if (key === f.indexKey && arrived < 2) {
          if (++arrived === 2) ready.resolve()
          await ready.promise
        }
        const swapped = await store.compareAndSwap(key, expected, next, options)
        if (!swapped) failed++
        else published.push(next.slice())
        return swapped
      },
    })
    const leftIds = [0, 1], rightIds = overlap ? [1, 2] : [2, 3]
    const left = await f.open(racing, leftIds), right = await f.open(racing, rightIds)
    const results = await Promise.all([
      left.packFolded(leftIds.map(i => f.records[i]!.opId)), right.packFolded(rightIds.map(i => f.records[i]!.opId)),
    ])
    expect(failed).toBe(1)
    expect(results.map(result => result.consumed)).toEqual([2, 2])
    expect(results.some(result => result.changed)).toBe(true)
    const index = await store.get(f.indexKey), expectedIds = [...new Set([...leftIds, ...rightIds])]
    expect(index).not.toBeNull()
    const packed = PackedFacts.decode(index!)
    expect(packed.size).toBe(expectedIds.length)
    expect(new Set(packed.sortedDigests()).size).toBe(expectedIds.length)
    for (const i of expectedIds) expect(await store.get(`${f.prefix}/enc-env/${f.records[i]!.digest}`)).toBeNull()

    // Neither stale delivery nor repeated delivery can replace the union or announce it twice.
    const cold = await f.open(adapter(store)), deltas: string[] = []
    cold.onFacts(delta => deltas.push(...delta.items.map(item => item.id)))
    expect(await cold.ingestStoreEntry(FACT_PACKS_KEY, index!, 'store')).toBe(true)
    cold.emit()
    expect(await cold.ingestStoreEntry(FACT_PACKS_KEY, index!, 'store')).toBe(false)
    expect(await cold.ingestStoreEntry(FACT_PACKS_KEY, published[0]!, 'store')).toBe(false)
    cold.emit()
    expect(deltas.sort()).toEqual(expectedIds.map(i => f.records[i]!.digest).sort())
    expect(cold.kernelInputs(false).size).toBe(expectedIds.length)
    const captured = cold.kernelInputs(false).get(f.records[0]!.opId)!
    await cold.packFolded(expectedIds.map(i => f.records[i]!.opId))
    await captured.load?.()
    expect(captured.core.operationId).toBe('operation-0')
    for (const i of expectedIds) expect(await cold.signedOperation(f.records[i]!.opId)).toEqual(f.records[i]!.signed)
    expect((await cold.exportById('private', cold.ids('private').ids())).encryptedEnvelopes).toHaveLength(expectedIds.length)
  })

  it('retains original facts without atomic publication, or after every publication attempt loses', async () => {
    const f = await fixture(2)
    for (const capability of ['absent', 'contended'] as const) {
      const store = new MemoryBytesStore()
      let attempts = 0
      const wrapped = adapter(store)
      if (capability === 'absent') delete wrapped.compareAndSwap
      else wrapped.compareAndSwap = async () => { attempts++; return false }
      const facts = await f.open(wrapped, [0, 1])
      expect(await facts.packFolded(f.records.map(record => record.opId))).toEqual({ consumed: 0, changed: false })
      expect(attempts).toBe(capability === 'absent' ? 0 : 16)
      expect(await store.get(f.indexKey)).toBeNull()
      for (const record of f.records) expect(await store.get(`${f.prefix}/enc-env/${record.digest}`)).toEqual(record.raw)
      expect((await facts.envelopesRaw()).length).toBe(2)
      if (capability === 'absent') expect(await store.keys(FACT_PACK_PREFIX)).toEqual([])
    }
  })

  it('rejects conflicting persistent metadata before deleting any original envelope', async () => {
    const f = await fixture(2), store = new MemoryBytesStore(), facts = await f.open(adapter(store), [0, 1])
    const first = f.records[0]!, core = decodeOperationCore(first.signed.coreBytes)
    const conflict = PackedFacts.empty().with(['ff'.repeat(32)], [[{
      opId: first.opId, digest: first.digest, logId: core.logId, author: core.author,
      authorTimestampMs: core.authorTimestampMs, operationId: 'forged-operation-name', group: 'default', epoch: 0,
    }]]).encode()
    await store.put(f.indexKey, conflict)
    await expect(facts.packFolded(f.records.map(record => record.opId))).rejects.toThrow('FACT_PACK_METADATA_MISMATCH')
    expect(await store.get(f.indexKey)).toEqual(conflict)
    for (const record of f.records) expect(await store.get(`${f.prefix}/enc-env/${record.digest}`)).toEqual(record.raw)
  })

  it('leaves sibling adoption observable when eviction fails after a successful union', async () => {
    const f = await fixture(), store = new MemoryBytesStore()
    const own = await f.open(adapter(store, { deleteMany: async () => { throw new Error('EVICTION_FAILED') } }), [0, 1])
    const sibling = await f.open(adapter(store), [2, 3])
    await sibling.packFolded(f.records.slice(2).map(record => record.opId))
    await expect(own.packFolded(f.records.slice(0, 2).map(record => record.opId))).rejects.toThrow('EVICTION_FAILED')
    expect(own.holdsOp(f.records[2]!.opId)).toBe(false)
    expect(await own.ingestStoreEntry(FACT_PACKS_KEY, (await store.get(f.indexKey))!, 'store')).toBe(true)
    expect(own.kernelInputs(false).size).toBe(4)
    for (const record of f.records) expect(await own.signedOperation(record.opId)).toEqual(record.signed)
  })

  it('keeps journal bodies through GC before publication and from a stale sibling afterward', async () => {
    const f = await fixture(2), store = new MemoryBytesStore(), written = deferred(), release = deferred()
    const boundaries: { key: string; durability: BytesStoreWriteOptions['durability'] }[] = []
    const writer = adapter(store, {
      put: async (key, bytes, options) => {
        await store.put(key, bytes)
        boundaries.push({ key, durability: options?.durability })
        if (key.startsWith(FACT_PACK_PREFIX)) { written.resolve(); await release.promise }
      },
      compareAndSwap: async (key, expected, next, options) => {
        boundaries.push({ key, durability: options?.durability })
        return store.compareAndSwap(key, expected, next, options)
      },
    })
    const facts = await f.open(writer, [0, 1]), stale = new ContentAddressedStore({ store: adapter(store) })
    await stale.put(utf8('collectible unrelated value'), [], 'private')
    const publishing = facts.packFolded(f.records.map(record => record.opId))
    await written.promise
    expect(await store.get(f.indexKey)).toBeNull()
    const [packKey] = await store.keys(FACT_PACK_PREFIX)
    expect(packKey).toBeDefined()
    expect((await stale.collectGarbage([])).deleted).toBeGreaterThan(0)
    expect(await store.get(packKey!)).not.toBeNull()
    release.resolve()
    expect((await publishing).consumed).toBe(2)
    await stale.collectGarbage([])
    expect(await store.get(packKey!)).not.toBeNull()
    expect(boundaries.filter(item => item.key.startsWith(FACT_PACK_PREFIX) || item.key === f.indexKey)).toEqual([
      { key: packKey, durability: 'strict' }, { key: f.indexKey, durability: 'strict' },
    ])
    const reopened = await f.open(adapter(store))
    reopened.adoptPacks((await store.get(f.indexKey))!)
    expect(await reopened.envelopesRaw()).toEqual(f.records.slice().sort((a, b) => a.opId.localeCompare(b.opId)).map(record => record.raw))
    for (const record of f.records) expect(await reopened.signedOperation(record.opId)).toEqual(record.signed)

    // The journal key is checked on a cold read, not trusted as a substitute for its bytes.
    await store.put(packKey!, Uint8Array.of(1, 2, 3))
    const corrupted = await f.open(adapter(store))
    corrupted.adoptPacks((await store.get(f.indexKey))!)
    await expect(corrupted.envelopesRaw()).rejects.toThrow('FACT_STORE_CORRUPT')
  })
})
