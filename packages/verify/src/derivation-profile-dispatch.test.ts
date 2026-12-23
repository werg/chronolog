import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { concatBytes, decodeUtf8, encodeCanonicalCbor, utf8, type CborMapKey, type CborValue } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, decodeDerivationNode, decodeTreeNode, MemoryBytesStore, parseCasRef, putBlobDag, putDerivationNode, putTreeDag, readBlobDag } from '@chronolog/records'
import {
  evaluateDerivation, putWasiProcV3Derivation, putWasiProcV3Descriptor, verifyDerivationOutput, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, wasiProcV3Stdout,
  type DerivationRunner,
} from '@chronolog/materializer'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'

describe('Layer 3 — derivation profile and invocation isolation', () => {
  it('cannot route a computation around its runner or authorize it with a forged persisted memo', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ minLength: 1, maxLength: 64 }),
      async payload => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const fn = casRef(await cas.put(utf8('profile-bound runtime'), [], 'public'))
        const spec = {
          format: 'chronolog-drv/v2' as const, fn, inputs: [], params: {},
          limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
        }
        const drv = await putDerivationNode(cas, { ...spec, profile: 'wasi-cas-v1' })
        const differentProfile = await putDerivationNode(cas, { ...spec, profile: 'wasi-proc-v3' })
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
        await expect(evaluateDerivation({ ...options, drvRefOrHash: unlinkedDrv, runners: { 'wasi-cas-v1': { '*': run } } }))
          .rejects.toThrow('DRV_NODE_LINKS_INVALID')
        expect(executions).toBe(0)
        await expect(evaluateDerivation({ ...options, runners: { 'wasi-cas-v1': { [differentProfile.ref]: run } } }))
          .rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-cas-v1')
        expect(executions).toBe(0)
        const registry = { [fn]: run }
        const result = await evaluateDerivation({ ...options, runners: { 'wasi-cas-v1': registry } })
        expect(result.outputHash).not.toBe(forged)
        expect(result.fromCache).toBe(false)
        expect(executions).toBe(1)
        expect((await evaluateDerivation({ ...options, runners: { 'wasi-cas-v1': registry } })).fromCache).toBe(true)
        await expect(evaluateDerivation({ ...options, runners: {} })).rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-cas-v1')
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
        intentId: 'generated-input', timeMs: 0,
      }
      const fn = casRef(await cas.put(utf8('program'), [], 'public'))
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2', profile: 'wasi-proc-v3', fn,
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
      async (bytes, timeMs, privatePartition) => {
        const partition = privatePartition ? 'private' : 'public'
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const program = await putBlobDag(cas, buildInvocationWasiProcWasm(), partition)
        const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
          program: casRef(program.hash), maxFuel: 100_000, maxMemoryBytes: 2 * 1024 * 1024 }, partition)
        const stdin = await putBlobDag(cas, bytes, partition)
        const inputs = { args: ['process'], env: Object.fromEntries([['__proto__', 'x']]), stdinRef: casRef(stdin.hash), intentId: `generated-${timeMs}`, timeMs }
        const drv = await putWasiProcV3Derivation(cas, { fn, inputs }, partition)
        const evaluated = await evaluateDerivation({ cas, drvRefOrHash: drv.ref, partition })
        const output = JSON.parse(decodeUtf8((await cas.get(evaluated.outputHash, partition))!.bytes)) as JsonValue
        expect(output).toMatchObject({ exitCode: 0, stderr: 'PWD=/mnt\0__proto__=x\0' })
        expect(await wasiProcV3Stdout(cas, output, partition)).toEqual(concatBytes(utf8('process\0'), bytes))

        const copy = new ContentAddressedStore({ store: new MemoryBytesStore() })
        await copy.putManyVerified(await cas.collectSubgraph([drv.hash, evaluated.outputHash], { allowedPartition: partition }))
        const repeated = await evaluateDerivation({ cas: copy, drvRefOrHash: drv.ref, partition })
        expect(repeated).toMatchObject({ outputRef: evaluated.outputRef, fromCache: false })
        if (privatePartition) {
          expect(copy.listKnownHashes('public')).toEqual([])
          expect(cas.listKnownHashes('public')).toEqual([])
        }
        const forged = casRef(await copy.put(utf8('signed or hashed claims cannot replace execution'), [], partition))
        expect(await verifyDerivationOutput({ cas: copy, drvRefOrHash: drv.ref, expectedOutputRef: forged, partition }))
          .toEqual({ valid: false, expectedOutputRef: forged, actualOutputRef: evaluated.outputRef })
      },
    ), { numRuns: 12 })
  })

  it('refuses repeated zero-byte input DAGs without reading them through', async () => {
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 1, max: 8 }), fc.integer({ min: 2, max: 64 }),
      async (depth, fanout) => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const program = await putBlobDag(cas, buildInvocationWasiProcWasm())
        const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
          program: casRef(program.hash), maxFuel: 100_000, maxMemoryBytes: 2 * 1024 * 1024 })
        let input = await cas.put(new Uint8Array(), [], 'public')
        for (let level = 0; level < depth; level++) {
          const bytes = encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
            ['format', 'chronolog-blob/v1'], ['bytes', 0n],
            ['children', Array.from({ length: fanout }, () => [input, 0n])],
          ]))
          input = await cas.put(bytes, [input], 'public')
        }
        const drv = await putWasiProcV3Derivation(cas, { fn, inputs: { stdinRef: casRef(input) } })
        await expect(evaluateDerivation({ cas, drvRefOrHash: drv.ref })).rejects.toThrow('DERIVATION_REFUSED:wasi:invalid_input')
      },
    ), { numRuns: 16 })
  })
})
