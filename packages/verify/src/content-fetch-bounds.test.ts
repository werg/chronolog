import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { fetchBoundedContent } from '../../peer-session/src/content-fetch.js'

const fresh = () => new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 1 })

describe('Layer 3 — bounded content graph admission', () => {
  it('has identical closure accounting across generated cache holes, shared edges and host batch splits', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(fc.uint8Array({ maxLength: 128 }), { minLength: 2, maxLength: 16 }),
      fc.nat(65_535), fc.integer({ min: 1, max: 4 }),
      async (payloads, cacheMask, batchSize) => {
        const source = fresh()
        const hashes: string[] = []
        const encoded = new Map<string, Uint8Array>()
        let edgeCount = 0
        for (const [index, payload] of payloads.entries()) {
          const prefix = utf8(`${index}:`)
          const bytes = new Uint8Array(prefix.length + payload.length)
          bytes.set(prefix); bytes.set(payload, prefix.length)
          const links = index === 0 ? [] : [...new Set([hashes[index - 1]!, hashes[Math.floor(index / 2)]!])]
          edgeCount += links.length
          const hash = await source.put(bytes, links, 'public')
          hashes.push(hash)
          encoded.set(hash, (await source.getRaw(hash, 'public'))!)
        }
        const target = fresh()
        let missing = hashes.length
        for (const [index, hash] of hashes.entries()) if ((cacheMask & (1 << index)) !== 0) {
          await target.putRaw(hash, encoded.get(hash)!, 'public')
          missing--
        }
        const bounds = {
          maxRoots: 1, maxNodes: hashes.length, maxEdges: edgeCount,
          maxBytes: [...encoded.values()].reduce((sum, bytes) => sum + bytes.length, 0),
        }
        const requested: string[] = []
        const fetch = async (want: readonly string[]) => {
          const selected = [...want].reverse().slice(0, batchSize)
          requested.push(...selected)
          return { nodes: selected.map(hash => ({ hash, encoded: encoded.get(hash)!, partition: 'public' as const })), absent: [] }
        }
        expect(await fetchBoundedContent(target, [hashes.at(-1)!], bounds, fetch)).toBe(missing)
        expect(new Set(requested).size).toBe(missing)
        for (const [hash, bytes] of encoded) expect(await target.getRaw(hash, 'public')).toEqual(bytes)
        expect(await fetchBoundedContent(target, [hashes.at(-1)!], bounds)).toBe(0)
        await expect(fetchBoundedContent(target, [hashes.at(-1)!], { ...bounds, maxBytes: bounds.maxBytes - 1 }))
          .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
        await expect(fetchBoundedContent(target, [hashes.at(-1)!], { ...bounds, maxNodes: bounds.maxNodes - 1 }))
          .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:nodes')
      },
    ), { numRuns: 32 })
  })

  it('never persists an otherwise valid row from a generated over-budget response', async () => {
    await fc.assert(fc.asyncProperty(fc.uint8Array({ minLength: 1, maxLength: 1024 }), async payload => {
      const source = fresh()
      const first = await source.put(payload, [], 'public')
      const second = await source.put(payload, [first], 'public')
      const rows = await Promise.all([first, second].map(async hash => ({ hash, encoded: (await source.getRaw(hash, 'public'))!, partition: 'public' as const })))
      const target = fresh()
      let attempts = 0
      await expect(fetchBoundedContent(target, [first, second], {
        maxRoots: 2, maxNodes: 2, maxEdges: 1, maxBytes: rows.reduce((sum, row) => sum + row.encoded.length, 0) - 1,
      }, async () => { attempts++; return { nodes: rows, absent: [] } }))
        .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
      expect(attempts).toBe(1)
      expect(await target.get(first, 'public')).toBeNull()
      expect(await target.get(second, 'public')).toBeNull()
    }), { numRuns: 24 })
  })
})
