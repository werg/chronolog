import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, DEFAULT_RUNTIME_MANIFEST, genesisLogId, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { signKeyExposure, type KeyExposure } from '../../materializer/src/key-exposure.js'
import { TopicKernel } from '../../materializer/src/kernel.js'
import { decodeMaterializedCache, encodeMaterializedCache } from '../../materializer/src/materialized-cache.js'

describe('retained post-quantum exposure context', () => {
  it('replays originals with independently held exposure collections instead of trusting cache evidence', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = await cas.put(utf8('export default {reduce(state,tx){return {ok:true,state:tx.payload}},query(state,input,ctx){return ctx.keyExposures(input.group,input.keyCommitment,input.mailboxVerifyKey)}};'), [], 'public')
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(37),
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 },
      initialTopics: {
        $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: {}, topics: { app: { module: `cas:sha256-${module}` } } },
        app: null,
      },
    }
    const logId = bytesToHex(genesisLogId(genesis))
    const exposures = Array.from({ length: 8 }, (_, i) => signKeyExposure(logId, 'default', new Uint8Array(32).fill(i + 1), {
      publicKey: '33'.repeat(1952), wrapKey: '66'.repeat(1184),
    }))
    expect(utf8(JSON.stringify(exposures)).length).toBeGreaterThan(65_536)
    // Individual payload limits remain unchanged; the collection is not one wire message.
    expect(() => canonicalJson(exposures as unknown as JsonValue)).toThrow('JSON payload is too large')
    for (const exposure of exposures) expect(() => canonicalJson(exposure as unknown as JsonValue)).not.toThrow()

    const source = new TopicKernel({ genesis, cas, keyExposures: exposures })
    const restored = new TopicKernel({ genesis, cas, keyExposures: [...exposures].reverse() })
    try {
      const core: OperationCore = { version: 1, logId: source.logId, author: new Uint8Array(1952).fill(41), operationId: 'exposure-cache',
        nonce: new Uint8Array(16), authorTimestampMs: 1n, visibility: 'public', updates: [{ topic: 'app', input: 'retained' }] }
      const input = { core, opId: operationIdDigest(core), verified: true }
      expect((await source.materialize([input])).outcomes[0]?.outcome).toBe('accepted')
      await source.commitExecutionState()
      const cache = decodeMaterializedCache(encodeMaterializedCache(source.exportMaterializedCache()))!
      expect(cache.keyExposures).toHaveLength(exposures.length)
      expect(await restored.restoreMaterializedCache(cache, [input])).toBe(true)
      expect(restored.revision()).toEqual(source.revision())
      expect(restored.topic('app')).toBe('retained')

      const independentlyHeld = structuredClone(restored.keyExposures)
      const revision = restored.revision()
      const assertIndependentEvidence = async () => {
        expect(restored.keyExposures).toEqual(independentlyHeld)
        expect(restored.exportMaterializedCache().keyExposures).toEqual(independentlyHeld)
        expect(restored.revision()).toEqual(revision)
        const exposure = independentlyHeld[0]!.payload
        expect(await restored.query('app', { group: exposure.group, keyCommitment: exposure.keyCommitment, mailboxVerifyKey: exposure.mailboxVerifyKey })).toEqual([exposure.recipient])
      }
      await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: exposures.length - 1 }), async index => {
        const changed = structuredClone(cache)
        const rows = changed.keyExposures as KeyExposure[]
        const selected = rows[index]!
        rows[index] = { ...selected, data: { signature: (selected.data.signature[0] === '0' ? '1' : '0') + selected.data.signature.slice(1) } }
        expect(await restored.restoreMaterializedCache(changed, [input])).toBe(true)
        await assertIndependentEvidence()
      }), { numRuns: 12, seed: 3701 })

      for (const keyExposures of [cache.keyExposures!.slice(1), [...cache.keyExposures!].reverse(), [...cache.keyExposures!, cache.keyExposures![0]!]]) {
        expect(await restored.restoreMaterializedCache({ ...cache, keyExposures }, [input])).toBe(true)
        await assertIndependentEvidence()
      }
      const malformed = structuredClone(cache)
      Object.defineProperty(malformed.keyExposures!, 0, { get() { throw new Error('must not invoke a cache accessor') } })
      expect(await restored.restoreMaterializedCache(malformed, [input])).toBe(true)
      await assertIndependentEvidence()
      // Reusing and mutating a candidate object cannot overwrite independently held evidence.
      const mutated = structuredClone(cache)
      expect(await restored.restoreMaterializedCache(mutated, [input])).toBe(true)
      const mutatedRows = mutated.keyExposures as KeyExposure[]
      mutatedRows.pop()
      expect(await restored.restoreMaterializedCache(mutated, [input])).toBe(true)
      await assertIndependentEvidence()
      expect(await restored.restoreMaterializedCache(cache, [])).toBe(false)
      const withoutEvidence = new TopicKernel({ genesis, cas })
      try {
        expect(await withoutEvidence.restoreMaterializedCache(cache, [input])).toBe(true)
        expect(withoutEvidence.keyExposures).toEqual([])
        const exposure = independentlyHeld[0]!.payload
        expect(await withoutEvidence.query('app', { group: exposure.group, keyCommitment: exposure.keyCommitment, mailboxVerifyKey: exposure.mailboxVerifyKey })).toEqual([])
        expect(withoutEvidence.revision().digest).not.toBe(revision.digest)
      } finally { withoutEvidence.dispose() }
    } finally { source.dispose(); restored.dispose() }
  })
})
