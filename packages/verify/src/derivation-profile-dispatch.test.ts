import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, utf8, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, decodeDerivationNode, decodeTreeNode, MemoryBytesStore, MerklePageFile, parseCasRef, putBlobDag, putDerivationNode, putTreeDag, readBlobDag } from '@chronolog/records'
import { createWasiProcessRunner, evaluateDerivation, readWasiProcessResultNode, verifyDerivationOutput, type DerivationRunner, type RegisteredDerivationProfile } from '@chronolog/materializer'
import { buildTestWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'

describe('Layer 3 — derivation profile and invocation isolation', () => {
  it('cannot route a computation through another profile or authorize it with a forged persisted memo', async () => {
    const profiles = fc.constantFrom<RegisteredDerivationProfile>('wasi-cas-v1', 'wasi-proc-v1', 'wasi-proc-v2', 'wasm-linux-step-experimental-v1')
    await fc.assert(fc.asyncProperty(
      fc.tuple(profiles, profiles).filter(([a, b]) => a !== b),
      fc.uint8Array({ minLength: 1, maxLength: 64 }),
      async ([profile, other], payload) => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const fn = casRef(await cas.put(utf8('profile-bound runtime'), [], 'public'))
        const spec = {
          format: 'chronolog-drv/v2' as const, fn, inputs: [], params: {},
          limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
        }
        const drv = await putDerivationNode(cas, { ...spec, profile })
        const differentProfile = await putDerivationNode(cas, { ...spec, profile: other })
        expect(drv.ref).not.toBe(differentProfile.ref)
        const forged = await cas.put(utf8('unexecuted memo claim'), [], 'public')
        const memo = { get: async () => forged, set: async () => {} }
        let executions = 0
        const run: DerivationRunner = async (_drv, _inputs, store, partition) => {
          executions++
          return casRef(await store.put(payload, [], partition))
        }
        const options = { cas, drvRefOrHash: drv.ref, memo }
        const rawDrv = (await cas.get(drv.hash, 'public'))!
        const unlinkedDrv = await cas.put(rawDrv.bytes, [], 'public')
        await expect(evaluateDerivation({ ...options, drvRefOrHash: unlinkedDrv, runners: { [profile]: { '*': run } } }))
          .rejects.toThrow('DRV_NODE_LINKS_INVALID')
        expect(executions).toBe(0)
        await expect(evaluateDerivation({ ...options, runners: { [other]: { '*': run, [fn]: run } } }))
          .rejects.toThrow(`DERIVATION_RUNNER_MISSING:${profile}`)
        expect(executions).toBe(0)
        const registry = { [fn]: run }
        const result = await evaluateDerivation({ ...options, runners: { [profile]: registry } })
        expect(result.outputHash).not.toBe(forged)
        expect(result.fromCache).toBe(false)
        expect(executions).toBe(1)
        expect((await evaluateDerivation({ ...options, runners: { [profile]: registry } })).fromCache).toBe(true)
        await expect(evaluateDerivation({ ...options, runners: { [other]: registry } }))
          .rejects.toThrow(`DERIVATION_RUNNER_MISSING:${profile}`)
        expect(executions).toBe(1)
      },
    ), { numRuns: 32 })
  })

  it('round-trips generated process file bytes and prototype-named invocation fields without hidden state', async () => {
    await fc.assert(fc.asyncProperty(fc.uint8Array({ maxLength: 256 }), fc.string({ maxLength: 64 }), async (bytes, value) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const files = Object.fromEntries([['__proto__', bytes], ['constructor', bytes], ['toString', bytes]])
      const tree = await putTreeDag(cas, files)
      const treeNode = await cas.get(tree.hash)
      const decoded = decodeTreeNode(treeNode!.bytes)
      expect(Object.getPrototypeOf(decoded.entries)).toBe(Object.prototype)
      expect(Object.keys(decoded.entries).sort()).toEqual(Object.keys(files).sort())
      for (const name of Object.keys(files)) {
        expect(await readBlobDag(cas, parseCasRef(decoded.entries[name]!))).toEqual(bytes)
      }
      const params = {
        args: ['process'], env: Object.fromEntries([['__proto__', value], ['constructor', value]]),
        intentId: 'generated-input', authorTimestampMs: 0, pageRoots: [],
      }
      const fn = casRef(await cas.put(utf8('program'), [], 'public'))
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn,
        inputs: [{ name: 'files', ref: tree.ref }], params,
        limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
      })
      const decodedDrv = decodeDerivationNode((await cas.get(drv.hash))!.bytes)
      expect(decodedDrv.params).toEqual(params)
      expect(Object.hasOwn(decodedDrv.params.env as object, '__proto__')).toBe(true)
    }), { numRuns: 32 })
  })

  it('independently reexecutes generated process inputs after CAS transfer, preserving partition and result identity', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ maxLength: 128 }), fc.integer({ min: 0, max: 1_000_000 }), fc.boolean(),
      async (bytes, timestamp, privatePartition) => {
        const partition = privatePartition ? 'private' : 'public'
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const program = await putBlobDag(cas, buildTestWasiProcWasm(), partition)
        const files = await putTreeDag(cas, Object.fromEntries([['__proto__', bytes], ['input.bin', bytes]]), partition)
        const stdin = await putBlobDag(cas, bytes, partition)
        const drv = await putDerivationNode(cas, {
          format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash),
          inputs: [{ name: 'files', ref: files.ref }, { name: 'stdin', ref: casRef(stdin.hash) }],
          params: { args: ['process'], env: {}, intentId: `generated-${timestamp}`, authorTimestampMs: timestamp, pageRoots: [] },
          limits: { maxFuel: 100_000, maxMemoryBytes: 2 * 1024 * 1024 }, verifiable: true,
        }, partition)
        const runners = { 'wasi-proc-v2': { '*': createWasiProcessRunner() } }
        const evaluated = await evaluateDerivation({ cas, drvRefOrHash: drv.ref, runners, partition })
        const result = await readWasiProcessResultNode(cas, evaluated.outputRef, partition)
        expect(result.exitCode).toBe(0)
        expect(Object.keys(result.committedPageRoots)).toHaveLength(1)
        const resultTree = decodeTreeNode((await cas.get(parseCasRef(result.filesRef), partition))!.bytes)
        expect(Object.hasOwn(resultTree.entries, '__proto__')).toBe(true)
        expect(await readBlobDag(cas, parseCasRef(resultTree.entries.__proto__!), partition)).toEqual(bytes)

        const copy = new ContentAddressedStore({ store: new MemoryBytesStore() })
        await copy.putManyVerified(await cas.collectSubgraph([drv.hash, evaluated.outputHash], { allowedPartition: partition }))
        const repeated = await evaluateDerivation({ cas: copy, drvRefOrHash: drv.ref, runners, partition })
        expect(repeated.outputRef).toBe(evaluated.outputRef)
        expect(repeated.fromCache).toBe(false)
        if (privatePartition) {
          expect(copy.listKnownHashes('public')).toEqual([])
          expect(cas.listKnownHashes('public')).toEqual([])
        }
        const forged = casRef(await copy.put(utf8('signed or hashed claims cannot replace execution'), [], partition))
        const checked = await verifyDerivationOutput({
          cas: copy, drvRefOrHash: drv.ref, expectedOutputRef: forged, runners, partition,
        })
        expect(checked.valid).toBe(false)
        expect(checked.actualOutputRef).toBe(evaluated.outputRef)
      },
    ), { numRuns: 12 })
  })

  it('rejects repeated zero-byte input DAGs before execution or output publication', async () => {
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 1, max: 8 }), fc.integer({ min: 2, max: 64 }),
      async (depth, fanout) => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const program = await putBlobDag(cas, buildTestWasiProcWasm())
        let input = await cas.put(new Uint8Array(), [], 'public')
        for (let level = 0; level < depth; level++) {
          const bytes = encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
            ['format', 'chronolog-blob/v1'], ['bytes', 0n],
            ['children', Array.from({ length: fanout }, () => [input, 0n])],
          ]))
          input = await cas.put(bytes, [input], 'public')
        }
        const drv = await putDerivationNode(cas, {
          format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash),
          inputs: [{ name: 'stdin', ref: casRef(input) }],
          params: { args: ['process'], env: {}, intentId: 'hostile-input', authorTimestampMs: 0, pageRoots: [] },
          limits: { maxFuel: 100_000, maxMemoryBytes: 2 * 1024 * 1024 }, verifiable: true,
        })
        const before = cas.listKnownHashes('public').slice().sort()
        await expect(evaluateDerivation({
          cas, drvRefOrHash: drv.ref, runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } },
        })).rejects.toThrow('CAS_BLOB_CANONICAL_INVALID')
        expect(cas.listKnownHashes('public').slice().sort()).toEqual(before)
      },
    ), { numRuns: 16 })
  })

  it('cannot borrow missing page links from a second declared input after a cold graph transfer', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 80 }), async index => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const program = await putBlobDag(cas, buildTestWasiProcWasm())
      const page = new MerklePageFile({
        dbRoot: null, cas, partition: 'public',
        onMissingCas(hash): never { throw new Error(`missing:${hash}`) },
      })
      page.writeFrom(index * 4096 + 5, Uint8Array.of(7))
      const legitimate = page.commit()
      const manifest = (await cas.get(legitimate, 'public'))!
      const unlinked = await cas.put(manifest.bytes, [], 'public')
      expect(unlinked).not.toBe(legitimate)
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: casRef(program.hash),
        inputs: [{ name: 'bad', ref: casRef(unlinked) }, { name: 'good', ref: casRef(legitimate) }],
        params: { args: ['process'], env: {}, intentId: 'page-ancestry', authorTimestampMs: 0, pageRoots: ['bad', 'good'] },
        limits: { maxFuel: 100_000, maxMemoryBytes: 2 * 1024 * 1024 }, verifiable: true,
      })
      const copy = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 1 })
      await copy.putManyVerified(await cas.collectSubgraph([drv.hash], { allowedPartition: 'public' }))
      const before = copy.listKnownHashes('public').slice().sort()
      await expect(evaluateDerivation({
        cas: copy, drvRefOrHash: drv.ref, runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } },
      })).rejects.toThrow('MERKLE_PAGE_GRAPH_INVALID')
      expect(copy.listKnownHashes('public').slice().sort()).toEqual(before)
    }), { numRuns: 12 })
  })
})
