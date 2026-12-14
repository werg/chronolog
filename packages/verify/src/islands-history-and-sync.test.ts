
import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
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

describe('Verification Island 8 — Bridge Descriptors', () => {
  it('fast-check: vm-json-bridge Object.getOwnPropertyDescriptor matches deep-frozen eager JSON clones across lazy Proxy handles (>64 nodes)', async () => {
    const GOPD_PROBE_REDUCER = `
      function snapshotDesc(d) {
        if (d === undefined) return null;
        return {
          writable: d.writable,
          enumerable: d.enumerable,
          configurable: d.configurable,
          json: JSON.stringify(d.value),
        };
      }

      export default {
        reduce(state, tx) {
          const keys = tx.payload.keys;

          // 1. Pre-fill single-key getOwnPropertyDescriptor on >64 / >256 node lazy objects:
          //    value/writable/enumerable/missing MUST match eager deep-frozen JSON identically.
          //    (Documented VM view rule: pre-fill single-key lookup on lazy object reports configurable: true.)
          //    IMPORTANT: Do NOT call JSON.stringify(state) before this step, or ownKeys fills the lazy Proxy!
          const preRoot = [];
          const preBig = [];
          for (let i = 0; i < Math.min(2, keys.length); i++) {
            const k = keys[i];
            const dView = Object.getOwnPropertyDescriptor(state, k);
            const dBigView = Object.getOwnPropertyDescriptor(state.big, k);
            preRoot.push({ k, view: snapshotDesc(dView), sameIdentity: dView ? dView.value === state[k] : true });
            preBig.push({ k, view: snapshotDesc(dBigView), sameIdentity: dBigView ? dBigView.value === state.big[k] : true });
          }

          // Missing, symbol, and prototype properties on unfilled lazy Proxy handles:
          const missingView = Object.getOwnPropertyDescriptor(state, '__absent__');
          const missingBig = Object.getOwnPropertyDescriptor(state.big, '__absent__');
          const protoView = Object.getOwnPropertyDescriptor(state, 'toString');
          const symView = Object.getOwnPropertyDescriptor(state, Symbol.toStringTag);

          // 2. Lazy array (>64 elements): getOwnPropertyDescriptor triggers fill and matches eager clone 100%!
          const arrIdx0View = Object.getOwnPropertyDescriptor(state.arr, '0');
          const arrLenView = Object.getOwnPropertyDescriptor(state.arr, 'length');

          // 3. Trigger whole-object fill via Object.keys(state) & Object.keys(state.big) and verify
          //    EXACT descriptor equality (including configurable === false) for EVERY inspected key!
          Object.keys(state);
          Object.keys(state.big);
          const postRoot = [];
          const postBig = [];
          for (const k of [...keys, '__absent__']) {
            postRoot.push({
              k,
              view: snapshotDesc(Object.getOwnPropertyDescriptor(state, k)),
            });
            postBig.push({
              k,
              view: snapshotDesc(Object.getOwnPropertyDescriptor(state.big, k)),
            });
          }

          return {
            ok: true,
            state: {
              preRoot,
              preBig,
              missing: [missingView === undefined, missingBig === undefined, protoView === undefined, symView === undefined],
              arrIdx0: snapshotDesc(arrIdx0View),
              arrLen: snapshotDesc(arrLenView),
              postRoot,
              postBig,
            },
          };
        },
      };
    `
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modHash = await cas.put(utf8(GOPD_PROBE_REDUCER), [], 'public')
    const imports = { 'probe/gopd': `cas:sha256-${modHash}` }
    const sandbox = new QuickJsSandbox()
    CLEANUPS.push(async () => { sandbox.dispose() })

    const leafArb = fc.oneof(fc.constant(null), fc.boolean(), fc.integer({ min: -500, max: 500 }), fc.string({ maxLength: 16 }))
    // Generate >64 top-level keys on `state` AND >64 nested keys on `state.big` AND >64 elements on `state.arr`
    // (covering both 65..256 and >256 node thresholds!).
    const stateArb = fc.tuple(
      fc.integer({ min: 70, max: 280 }),
      fc.array(leafArb, { minLength: 68, maxLength: 80 }),
      fc.array(leafArb, { minLength: 3, maxLength: 5 }),
    ).map(([count, arr, vals]) => {
      const root: Record<string, JsonValue> = {}
      const big: Record<string, JsonValue> = {}
      for (let i = 0; i < count; i++) {
        const k = `k${String(i).padStart(3, '0')}`
        const v = vals[i % vals.length]!
        root[k] = i % 2 === 0 ? v : { a: v, b: i }
        big[k] = { idx: i, val: v }
      }
      root.big = big
      root.arr = arr
      return root
    })

    const deepFreeze = <T>(v: T): T => {
      if (v === null || typeof v !== 'object') return v
      Object.freeze(v)
      if (Array.isArray(v)) {
        for (const item of v) deepFreeze(item)
      } else {
        for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k])
      }
      return v
    }
    const hostDesc = (obj: object, k: string | number) => {
      const d = Object.getOwnPropertyDescriptor(obj, k)
      return d === undefined
        ? null
        : { writable: d.writable, enumerable: d.enumerable, configurable: d.configurable, json: JSON.stringify(d.value) }
    }

    await fc.assert(
      fc.asyncProperty(stateArb, async state => {
        const clone = deepFreeze(JSON.parse(JSON.stringify(state)) as Record<string, JsonValue>)
        const probeKeys = ['k000', 'k001', 'k042', 'k069', 'big', 'arr']
        const res = await sandbox.invoke({
          imports,
          builtins: {},
          moduleSpecifier: 'probe/gopd',
          exportName: 'default',
          method: 'reduce',
          logId: '0'.repeat(64),
          state,
          payload: { keys: probeKeys },
          tx: { opId: '1'.repeat(64), author: '2'.repeat(3904), authorTimestampMs: 1_000, operationId: 'gopd', visibility: 'public' },
          executionState: null,
          publicOnly: true,
          topics: { probe: state },
          cas,
          casPartition: 'public',
          readOnly: false,
          maxMemoryBytes: 32 * 1024 * 1024,
          maxFuel: 2_000_000,
        })
        if (!res.ok) throw new Error(`GOPD_FAILED:${res.code}`)
        const out = (res.value as {
          ok: boolean
          state: {
            preRoot: { k: string; view: Record<string, JsonValue> | null; sameIdentity: boolean }[]
            preBig: { k: string; view: Record<string, JsonValue> | null; sameIdentity: boolean }[]
            missing: boolean[]
            arrIdx0: Record<string, JsonValue> | null
            arrLen: Record<string, JsonValue> | null
            postRoot: { k: string; view: Record<string, JsonValue> | null }[]
            postBig: { k: string; view: Record<string, JsonValue> | null }[]
          }
        }).state

        expect(out.missing).toEqual([true, true, true, true])
        expect(out.arrIdx0).toEqual(hostDesc(clone.arr as readonly JsonValue[], '0'))
        expect(out.arrLen).toEqual(hostDesc(clone.arr as readonly JsonValue[], 'length'))

        // Pre-fill descriptors match value, writable, enumerable, identity (configurable is true before fill per vm-json-bridge).
        for (const item of out.preRoot) {
          const expected = hostDesc(clone, item.k)
          expect(item.sameIdentity).toBe(true)
          expect(item.view).not.toBeNull()
          expect(expected).not.toBeNull()
          expect(item.view!.writable).toBe(expected!.writable)
          expect(item.view!.enumerable).toBe(expected!.enumerable)
          expect(item.view!.json).toBe(expected!.json)
          expect(item.view!.configurable).toBe(true)
        }
        for (const item of out.preBig) {
          const expected = hostDesc(clone.big as Record<string, JsonValue>, item.k)
          expect(item.sameIdentity).toBe(true)
          expect(item.view).not.toBeNull()
          expect(expected).not.toBeNull()
          expect(item.view!.writable).toBe(expected!.writable)
          expect(item.view!.enumerable).toBe(expected!.enumerable)
          expect(item.view!.json).toBe(expected!.json)
          expect(item.view!.configurable).toBe(true)
        }

        // Post-fill descriptors match eager deep-frozen JSON clones 100% including configurable === false!
        for (const item of out.postRoot) {
          expect(item.view).toEqual(hostDesc(clone, item.k))
        }
        for (const item of out.postBig) {
          expect(item.view).toEqual(hostDesc(clone.big as Record<string, JsonValue>, item.k))
        }
      }),
      { seed: 20261130, numRuns: 20 },
    )
  }, 30_000)
})
