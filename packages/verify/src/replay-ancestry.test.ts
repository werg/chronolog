import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore,
  type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  computeStateRoot, createReplayCheckpoint, evaluateDerivation, QuickJsSandbox,
  type KernelOperationInput,
} from '@chronolog/materializer'

describe('Layer 3 — strict replay ancestry', () => {
  it('agrees with full replay for arbitrary signed suffixes, but rejects asserted prefixes even after memoized compatibility replay', async () => {
    const key = await generateSigningKeyPair()
    await fc.assert(fc.asyncProperty(
      fc.array(fc.integer({ min: -20, max: 20 }), { minLength: 2, maxLength: 6 }),
      fc.integer({ min: 1, max: 500 }),
      async (amounts, forgedDelta) => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const module = await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: s + tx.payload }; } };'), [], 'public')
        const genesis: LogGenesis = {
          version: 1, privateLog: false, salt: new Uint8Array(16).fill(71),
          limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
          initialTopics: {
            $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(module) }, topics: { counter: { module: 'counter' } } },
            counter: 0,
          },
        }
        const signed = new Map<string, SignedOperation>()
        const inputs: KernelOperationInput[] = []
        for (const [index, amount] of amounts.entries()) {
          const core: OperationCore = {
            version: 1, logId: genesisLogId(genesis), author: key.publicKeyBytes,
            operationId: `increment-${index}`, authorTimestampMs: BigInt(index + 1), nonce: new Uint8Array(16).fill(index + 1),
            visibility: 'public', updates: [{ topic: 'counter', input: amount }],
          }
          const opId = operationIdDigest(core)
          signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
          inputs.push({ core, opId })
        }
        const signedOperation = async (id: string) => signed.get(id) ?? null
        const first = await createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, 1), signedOperation })
        const full = await createReplayCheckpoint({ genesis, cas, inputs: [...inputs].reverse(), signedOperation })
        const composed = await createReplayCheckpoint({
          genesis, cas, inputs: inputs.slice(1), signedOperation,
          base: { computation: first.derivation, verification: 'replayed' },
        })
        const topics = { ...first.cache.topics, counter: Number(first.cache.topics.counter) + forgedDelta }
        const forged = await createReplayCheckpoint({
          genesis, cas, inputs: inputs.slice(1), signedOperation,
          stateBase: { cache: { ...first.cache, topics, stateRoot: computeStateRoot(topics, false, first.cache.executionState) }, verification: 'replayed' },
        })
        const sandbox = new QuickJsSandbox()
        const entries = new Map<string, string>()
        const memo = { get: async (hash: string) => entries.get(hash) ?? null, set: async (hash: string, value: string) => { entries.set(hash, value) } }
        try {
          const verified = await evaluateDerivation({ drvRefOrHash: composed.derivation.drvRef, cas, sandbox, replayOptions: { requireVerifiedAncestry: true } })
          expect(verified.outputRef).toBe(full.derivation.outputRef)
          expect(full.cache.topics.counter).toBe(amounts.reduce((sum, amount) => sum + amount, 0))
          await evaluateDerivation({ drvRefOrHash: forged.derivation.drvRef, cas, sandbox, memo })
          expect(entries.size).toBe(1)
          expect(forged.cache.topics.counter).not.toBe(full.cache.topics.counter)
          await expect(evaluateDerivation({
            drvRefOrHash: forged.derivation.drvRef, cas, sandbox, memo, replayOptions: { requireVerifiedAncestry: true },
          })).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
        } finally { sandbox.dispose() }
      },
    ), { numRuns: 20 })
  })
})
