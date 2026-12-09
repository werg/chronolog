import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  DerivationTable, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
  createWasiProcessRunner, evaluateDerivation, putWasiProcessDescriptor,
  type DerivationClaim, type WasiProcessDerivationOutput,
} from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, contentResourceHashes, putBlobDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm, buildManyFilesWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'

const signer = '1'.repeat(64)
const sandbox = { invoke: async (): Promise<never> => { throw new Error('not a machine execution') } }
const ascii = fc.array(fc.integer({ min: 32, max: 126 }), { maxLength: 20 }).map(bytes => String.fromCharCode(...bytes))

describe('Layer 3 — reducer WASI derivations', () => {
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
        fn, inputs: { inputs: { stdin: casRef(stdin.hash) }, params: { args, env: { LANG: 'C' }, intentId: `work-${time}`, authorTimestampMs: time, pageRoots: [] } },
        context: { version: contextVersion },
      }
      await executor.resolve(request)
      const answer = executor.known(request)!
      const output = answer.output as unknown as WasiProcessDerivationOutput
      // Another store/cache and runner independently reproduce the canonical process node.
      const cold = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const replay = await evaluateDerivation({ cas: cold, drvRefOrHash: output.derivationRef, runners: { 'wasi-proc-v1': { '*': independent } } })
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
