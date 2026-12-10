import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  DerivationTable, QuickJsSandbox, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
  createWasiProcessRunner, evaluateDerivation, putWasiProcessDescriptor, readWasiProcessResultNode,
  type DerivationClaim, type WasiProcessDerivationOutput,
} from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, contentResourceHashes, putBlobDag, putDerivationNode, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm, buildManyFilesWasiProcWasm, buildManyPageHandlesWasiProcWasm, buildWasiImportCallWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { createLog, createLogIdentity, LogService, LogSession } from '../../peer-session/src/log-session.js'

const signer = '1'.repeat(64)
const sandbox = { invoke: async (): Promise<never> => { throw new Error('not a machine execution') } }
const ascii = fc.array(fc.integer({ min: 32, max: 126 }), { maxLength: 20 }).map(bytes => String.fromCharCode(...bytes))

describe('Layer 3 — reducer WASI derivations', () => {
  it('reproduces refusals for unknown process functions on an independent executor', async () => {
    await fc.assert(fc.asyncProperty(ascii, async suffix => {
      const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
      const wasm = await putBlobDag(cas, buildWasiImportCallWasm(`unknown_${suffix}`, []), 'public')
      const fn = await putWasiProcessDescriptor(cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE,
        program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 100_000 })
      const request = { fn, inputs: { inputs: {}, params: { args: [], env: {}, intentId: 'imports', authorTimestampMs: 1, pageRoots: [] } }, context: null }
      const execute = (target: ContentAddressedStore) => new DerivationTable({
        cas: target, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' },
      }).verifyRequest(request)
      const first = await execute(cas)
      const cold = await execute(new ContentAddressedStore({ store }))
      expect(first?.output).toEqual({ rejected: 'wasi:module_rejected' })
      expect(cold?.outputRoot).toBe(first!.outputRoot)
    }), { numRuns: 20 })
  })

  it('accepts a page inventory precisely when the complete standalone result fits the reducer JSON boundary', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 740, max: 830 }), async count => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const program = casRef((await putBlobDag(cas, buildManyPageHandlesWasiProcWasm(count), 'public')).hash)
      const limits = { maxMemoryBytes: 1024 * 1024, maxFuel: 10_000_000 }
      const params = { args: [], env: {}, intentId: 'handles', authorTimestampMs: 1, pageRoots: [] }
      const fn = await putWasiProcessDescriptor(cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program, ...limits })
      const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
      const answer = await table.verifyRequest({ fn, inputs: { inputs: {}, params }, context: null })
      const { ref: derivationRef } = await putDerivationNode(cas, { format: 'chronolog-drv/v2',
        profile: WASI_PROCESS_PROFILE, fn: program, inputs: [], params, limits, verifiable: true }, 'public')
      const { outputRef: resultRef } = await evaluateDerivation({ cas, drvRefOrHash: derivationRef,
        runners: { [WASI_PROCESS_PROFILE]: { '*': createWasiProcessRunner() } } })
      const result = { ...await readWasiProcessResultNode(cas, resultRef), derivationRef, resultRef }
      expect(Object.keys(result.committedPageRoots)).toHaveLength(count)
      expect(answer?.output).toEqual(utf8(JSON.stringify(result)).length > 65_536 ? { rejected: 'wasi:output_limit' } : result)
    }), { numRuns: 10 })
  })

  it('agrees on invalid guest ranges across cold hosts without turning host RangeErrors into guest outcomes', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 65_533, max: 65_560 }), fc.integer({ min: 4, max: 32 }), async (pointer, length) => {
      const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
      const wasm = await putBlobDag(cas, buildWasiImportCallWasm('random_get', [pointer, length]), 'public')
      const fn = await putWasiProcessDescriptor(cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE,
        program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 100_000 })
      const request = { fn, inputs: { inputs: {}, params: { args: [], env: {}, intentId: 'ranges', authorTimestampMs: 1, pageRoots: [] } }, context: null }
      const execute = async (target: ContentAddressedStore) => {
        const table = new DerivationTable({ cas: target, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
        await table.resolve(request)
        return table.known(request)!
      }
      const first = await execute(cas)
      const cold = await execute(new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 }))
      expect(first.output).toEqual({ rejected: 'wasi:trap' }); expect(cold.outputRoot).toBe(first.outputRoot)
      const hostFault = new ContentAddressedStore({ store })
      const get = hostFault.get.bind(hostFault)
      hostFault.get = async (hash, partition) => {
        if (hash === wasm.hash) throw new RangeError('device allocation failed')
        return get(hash, partition)
      }
      await expect(execute(hostFault)).rejects.toThrow('device allocation failed')
    }), { numRuns: 20 })
  })
  it('reproduces cold authored preflights on a warm independent executor across generated inputs', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      await fc.assert(fc.asyncProperty(ascii, async text => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
        const descriptor = await putWasiProcessDescriptor(cas, {
          format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
          maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
        })
        const module = await putPackageDag(cas, {
          name: 'test/cold-wasi-preflight', version: '1.0.0', runtime: 'esm-quickjs',
          files: { 'index.mjs': `
            import { derive } from 'chronolog:derive';
            import { put } from 'chronolog:cas';
            export default {
              reduce(state, tx, ctx) {
                const stdin = 'cas:sha256-' + put(tx.payload.stdin);
                const result = derive({ fn: ctx.config.derive.descriptors[0], context: null, inputs: {
                  inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.opId,
                    authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
                } });
                return { ok: true, state: result };
              },
              query(state) { return state; },
            };
          ` }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
        }, 'public')
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, { creator: owner, domains: [
          { domain: 'os', label: 'public', isDefaultDomain: true, topics: ['process'], order: 'arrival' },
        ] })
        const warm = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: { cas, sandbox, derive: { policy: { mode: 'execute' }, attest: false } },
        })
        await warm.bootFromHost()
        expect((await warm.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {},
          config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
        await warm.syncWithHost()
        const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheEntries: 1 })
        const cold = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: { cas: coldCas, sandbox, derive: { policy: { mode: 'execute' }, attest: false } },
        })
        await cold.bootFromHost()
        await cold.fetchContent([descriptor.slice('cas:sha256-'.length)], undefined, { links: false })
        expect(await coldCas.get(wasm.hash, 'public')).toBeNull()
        const authored = await cold.authorCommand({ domain: 'os', topic: 'process', command: 'run',
          input: { stdin: text }, attest: true,
        })
        expect(authored.provisionalOutcome?.status).toBe('accepted')
        expect(extractClaimAssertions(authored.fact)).toMatchObject([{ kind: 'execution', runtime: 'wasi-proc-v2' }])
        await cold.syncWithHost()
        await warm.syncWithHost()
        expect(await cold.query('os', 'process', null)).toEqual(await warm.query('os', 'process', null))
        expect(cold.interruptedFolds.size).toBe(0)
        expect(warm.interruptedFolds.size).toBe(0)
      }), { numRuns: 6 })
    } finally { sandbox.dispose() }
  })

  it('refuses generated oversized file inventories identically on cold executors without publishing guest artifacts', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 8000, max: 8015 }), async count => {
      const store = new MemoryBytesStore()
      const cas = new ContentAddressedStore({ store })
      const wasm = await putBlobDag(cas, buildManyFilesWasiProcWasm(count), 'public')
      const fn = await putWasiProcessDescriptor(cas, {
        format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 10_000_000,
      })
      const request = {
        fn, inputs: { inputs: {}, params: { args: [], env: {}, intentId: `many-files-${count}`, authorTimestampMs: 1, pageRoots: [] } },
        context: null,
      }
      const before = new Set(await store.keys(''))
      const execute = async (target: ContentAddressedStore) => {
        const table = new DerivationTable({ cas: target, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
        await table.resolve(request)
        return table.known(request)!
      }
      const first = await execute(cas)
      const cold = await execute(new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 }))
      expect(first.output).toEqual({ rejected: 'wasi:output_limit' })
      expect(cold.outputRoot).toBe(first.outputRoot)
      expect((await store.keys('')).filter(key => !before.has(key))).toHaveLength(3)
    }), { numRuns: 4 })
  })

  it('matches independent canonical replay across generated inputs and overturns trusted mutations before reuse as executed state', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
    const fn = await putWasiProcessDescriptor(cas, {
      format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
      maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
    })
    const executor = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
    const independent = createWasiProcessRunner()
    await fc.assert(fc.asyncProperty(ascii, fc.array(ascii, { maxLength: 4 }), fc.nat(10_000), fc.nat(4), async (text, args, time, contextVersion) => {
      const stdin = await putBlobDag(cas, utf8(text), 'public')
      const request = {
        fn, inputs: { inputs: { stdin: casRef(stdin.hash) }, params: { args, env: { $f: text }, intentId: `work-${time}`, authorTimestampMs: time, pageRoots: [] } },
        context: { version: contextVersion },
      }
      await executor.resolve(request)
      const answer = executor.known(request)!
      const output = answer.output as unknown as WasiProcessDerivationOutput
      // Another store/cache and runner independently reproduce the canonical process node.
      const cold = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const replay = await evaluateDerivation({ cas: cold, drvRefOrHash: output.derivationRef, runners: { 'wasi-proc-v2': { '*': independent } } })
      expect(replay.outputRef).toBe(output.resultRef)

      const claim: DerivationClaim = { runtime: WASI_PROCESS_PROFILE, signerHex: signer, outputRoot: answer.outputRoot, readsRoot: answer.readsRoot, factId: 'f'.repeat(64) }
      const trust = (claims: DerivationClaim[]) => new DerivationTable({ cas: cold, sandbox, allowed: new Set([fn]), policy: { mode: 'claims-only', trustedSigners: new Set([signer]), threshold: 1 }, claims: () => claims })
      const honest = trust([claim])
      await honest.resolve(request)
      expect(honest.known(request)?.output).toEqual(output)
      expect(await honest.verifyClaimed()).toEqual({ verified: 1, overturned: [] })

      const mutation = { ...output, exitCode: contextVersion + 1 } as unknown as JsonValue
      const wrong = casRef(await cas.put(utf8(canonicalJson(mutation)), contentResourceHashes([mutation]), 'public'))
      const forged = trust([{ ...claim, outputRoot: wrong }])
      await forged.resolve(request)
      expect(forged.known(request)?.basis).toBe('claimed')
      expect((await forged.verifyClaimed()).overturned).toMatchObject([{ claimedOutputRoot: wrong, executedOutputRoot: answer.outputRoot }])
      expect(forged.known(request)?.output).toEqual(output)
      expect(forged.hasClaimed).toBe(false)

      await expect(trust([claim]).resolve({ ...request, context: { version: contextVersion + 1 } })).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
      await expect(trust([{ ...claim, runtime: 'riscv-linux-v1' }]).resolve(request)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
    }), { numRuns: 40 })
  })
})
