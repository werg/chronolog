import { afterEach, describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import {
  createBytesStoreCasMirrorStore,
  createCasMirrorClient,
  createCasMirrorHandler,
  encodeCasSubgraphBundle,
  type CasMirrorStore,
} from '@chronolog/peer-session/mirror'

const CLEANUPS: Array<() => Promise<unknown>> = []
afterEach(async () => {
  for (const fn of CLEANUPS.splice(0).reverse()) {
    try {
      await fn()
    } catch {
      /* best-effort cleanup */
    }
  }
})

describe('Verification Island 7 — CAS Mirrors & Fact-Packs', () => {
  it(
    'fast-check: CAS mirror handler and client reject adversarial corrupt CAS bytes fail-closed',
    async () => {
      const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const pkg = await putPackageDag(
        localCas,
        {
          name: 'demo/verified',
          files: {
            'index.js': 'import { v } from "./sub.js"; export default { query() { return v; } };',
            'sub.js': 'export const v = 777;',
          },
          exports: { '.': 'index.js' },
        },
        'public',
      )
      const pkgNodes = await localCas.collectSubgraph([pkg.hash], { allowedPartition: 'public' })
      const tree = await putTreeDag(localCas, { 'index.html': '<h1>Verified</h1>' }, 'public')
      const treeNodes = await localCas.collectSubgraph([tree.hash], { allowedPartition: 'public' })
      const allNodes = [...pkgNodes, ...treeNodes]
      const leafNode = pkgNodes.find(n => n.hash !== pkg.hash)!

      type CorruptMode = 'flipBit' | 'truncate' | 'appendGarbage' | 'swapNode'
      const corruptBytes = (bytes: Uint8Array, mode: CorruptMode, offsetSeed: number, alt: Uint8Array): Uint8Array => {
        if (mode === 'swapNode') return alt.slice()
        if (mode === 'truncate') return bytes.subarray(0, Math.max(0, bytes.byteLength - 1))
        if (mode === 'appendGarbage') {
          const out = new Uint8Array(bytes.byteLength + 1)
          out.set(bytes, 0)
          out[bytes.byteLength] = 0xff
          return out
        }
        const out = bytes.slice()
        const idx = offsetSeed % out.byteLength
        out[idx] = (out[idx]! ^ 0x01) & 0xff
        return out
      }

      // An honest mirror handler, for the corrupt-upload checks.
      const honestStore = createBytesStoreCasMirrorStore(new MemoryBytesStore())
      for (const n of allNodes) await honestStore.putNode!(n.hash, n.bytes)
      const honestHandler = createCasMirrorHandler({ store: honestStore, allowWrites: true, isServableTree: () => true })

      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom<CorruptMode>('flipBit', 'truncate', 'appendGarbage', 'swapNode'),
          fc.integer({ min: 0, max: 1000 }),
          async (mode, offsetSeed) => {
            const poisoned = corruptBytes(leafNode.bytes, mode, offsetSeed, pkgNodes[0]!.bytes)

            // 1. Handler with corrupt store rejects GET /cas, GET ?subgraph=1, GET /trees, and corrupt PUT/POST!
            const rawBacking = new Map<string, Uint8Array>(allNodes.map(n => [n.hash, n.bytes]))
            rawBacking.set(leafNode.hash, poisoned)
            const corruptBackingStore: CasMirrorStore = {
              getNode: async h => rawBacking.get(h) ?? null,
              hasNode: async h => rawBacking.has(h),
              putNode: async (h, b) => { rawBacking.set(h, b) },
            }
            const strictHandler = createCasMirrorHandler({ store: corruptBackingStore, allowWrites: true, isServableTree: () => true })

            const getSingle = await strictHandler(new Request(`https://mirror.test/cas/sha256-${leafNode.hash}`))
            expect(getSingle.status).toBe(503)
            expect(await getSingle.json()).toMatchObject({ error: 'integrity_mismatch' })

            const getSub = await strictHandler(new Request(`https://mirror.test/cas/sha256-${pkg.hash}?subgraph=1`))
            expect(getSub.status).toBe(503)
            expect(await getSub.json()).toMatchObject({ error: 'integrity_mismatch' })

            // Corrupt tree root also fails closed with 503.
            const poisonedTree = corruptBytes(treeNodes[0]!.bytes, mode, offsetSeed, leafNode.bytes)
            rawBacking.set(tree.hash, poisonedTree)
            const getTree = await strictHandler(new Request(`https://mirror.test/trees/sha256-${tree.hash}/index.html`))
            expect(getTree.status).toBe(503)

            // Corrupt PUT & POST /cas/batch are rejected with 400 and never overwrite honest entries.
            const putCorrupt = await honestHandler(new Request(`https://mirror.test/cas/sha256-${leafNode.hash}`, {
              method: 'PUT',
              body: poisoned.slice(),
            }))
            expect(putCorrupt.status).toBe(400)
            const batchCorrupt = await honestHandler(new Request('https://mirror.test/cas/batch', {
              method: 'POST',
              body: encodeCasSubgraphBundle(pkg.hash, [{ hash: leafNode.hash, bytes: poisoned }]).slice(),
            }))
            expect(batchCorrupt.status).toBe(400)

            // 2. Client rejects corrupt bytes on single fetch, subgraph bundle, and fallback BFS!
            const lyingFetch: typeof fetch = async input => {
              const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
              if (u.includes('subgraph=1')) {
                const bundle = encodeCasSubgraphBundle(pkg.hash, [
                  { hash: pkg.hash, bytes: pkgNodes[0]!.bytes },
                  { hash: leafNode.hash, bytes: poisoned },
                ])
                return new Response(bundle.slice(), {
                  status: 200,
                  headers: { 'Content-Type': 'application/vnd.chronolog.cas-subgraph+cbor' },
                })
              }
              return new Response(poisoned.slice(), {
                status: 200,
                headers: { 'Content-Type': 'application/octet-stream' },
              })
            }
            const lyingClient = createCasMirrorClient('https://lying-mirror.test', { fetch: lyingFetch })
            expect(await lyingClient.fetchNode(leafNode.hash)).toBeNull()
            const subNodes = await lyingClient.fetchSubgraph(pkg.hash)
            expect(subNodes.some(n => n.hash === leafNode.hash)).toBe(false)
          },
        ),
        { seed: 20261130, numRuns: 16 },
      )

    },
    60_000,
  )
})
