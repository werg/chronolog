import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  DEFAULT_RUNTIME_MANIFEST, effectiveGenesisHash, generateEd25519KeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin, signOperationCore,
  type ComputationResult, type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { evaluateDerivation, type DerivationMemoCache } from './derivation.js'
import { computeStateRoot, type KernelOperationInput } from './kernel.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { createReplayCheckpoint, type ReplayDerivationOptions } from './replay-derivation.js'

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const source = await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: s + tx.payload }; } };'), [], 'public')
  const genesis: LogGenesis = {
    version: 1, privateLog: false, salt: new Uint8Array(16).fill(37),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(source) }, topics: { counter: { module: 'counter' } } },
      counter: 0,
    },
  }
  const key = await generateEd25519KeyPair()
  const signed = new Map<string, SignedOperation>()
  async function op(time: number, origin = genesis): Promise<KernelOperationInput> {
    const core: OperationCore = {
      version: 1, logId: genesisLogId(origin), author: key.publicKeyBytes,
      operationId: `increment-${time}`, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time),
      visibility: 'public', updates: [{ topic: 'counter', input: time }],
    }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
    return { core, opId }
  }
  const signedOperation = async (id: string) => signed.get(id) ?? null
  const compile = (inputs: readonly KernelOperationInput[], base?: ComputationResult) =>
    createReplayCheckpoint({ genesis, cas, inputs, signedOperation, ...(base === undefined ? {} : { base: { computation: base, verification: 'replayed' } }) })
  return { cas, genesis, key, op, signedOperation, compile }
}

async function evaluate(cas: ContentAddressedStore, computation: ComputationResult, replayOptions: ReplayDerivationOptions, memo?: DerivationMemoCache) {
  const sandbox = new QuickJsSandbox()
  try {
    return await evaluateDerivation({ drvRefOrHash: computation.drvRef, cas, sandbox, replayOptions, ...(memo === undefined ? {} : { memo }) })
  } finally { sandbox.dispose() }
}

describe('strict replay ancestry', () => {
  it('independently reproduces a complete multi-step ancestry from root genesis', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2), c = await f.op(3)
    const first = await f.compile([a])
    const second = await f.compile([b], first.derivation)
    const third = await f.compile([c], second.derivation)
    expect((await evaluate(f.cas, third.derivation, { requireVerifiedAncestry: true })).outputRef).toBe(third.derivation.outputRef)
    expect(third.derivation.outputRef).toBe((await f.compile([c, a, b])).derivation.outputRef)
  })

  it('rejects a self-consistent forged state with a valid suffix and inherited state bases', async () => {
    const f = await fixture()
    const first = await f.compile([await f.op(1)])
    const topics = { ...first.cache.topics, counter: 900 }
    const forged = { ...first.cache, topics, stateRoot: computeStateRoot(topics, false, first.cache.executionState) }
    const suffix = await createReplayCheckpoint({
      genesis: f.genesis, cas: f.cas, inputs: [await f.op(2)], signedOperation: f.signedOperation,
      stateBase: { cache: forged, verification: 'replayed' },
    })
    expect(suffix.cache.topics.counter).toBe(902)
    // Compatibility replay establishes only the suffix, even if a caller labels the state replayed.
    expect((await evaluate(f.cas, suffix.derivation, {})).outputRef).toBe(suffix.derivation.outputRef)
    await expect(evaluate(f.cas, suffix.derivation, { requireVerifiedAncestry: true })).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
    const inherited = await f.compile([await f.op(3)], suffix.derivation)
    expect(inherited.cache.topics.counter).toBe(905)
    expect((await evaluate(f.cas, inherited.derivation, {})).outputRef).toBe(inherited.derivation.outputRef)
    await expect(evaluate(f.cas, inherited.derivation, { requireVerifiedAncestry: true })).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
  })

  it('cannot accept state ancestry through a previously populated shared memo', async () => {
    const f = await fixture()
    const first = await f.compile([await f.op(1)])
    const suffix = await createReplayCheckpoint({
      genesis: f.genesis, cas: f.cas, inputs: [await f.op(2)], signedOperation: f.signedOperation,
      stateBase: { cache: first.cache, verification: 'admitted' },
    })
    const entries = new Map<string, string>()
    let gets = 0, sets = 0
    const memo = {
      get: async (key: string) => { gets++; return entries.get(key) ?? null },
      set: async (key: string, value: string) => { sets++; entries.set(key, value) },
    }
    await evaluate(f.cas, suffix.derivation, {}, memo)
    expect((await evaluate(f.cas, suffix.derivation, {}, memo)).fromCache).toBe(true)
    expect(entries.get(parseCasRef(suffix.derivation.drvRef))).toBe(parseCasRef(suffix.derivation.outputRef))
    const before = { gets, sets }
    await expect(evaluate(f.cas, suffix.derivation, { requireVerifiedAncestry: true }, memo)).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
    expect({ gets, sets }).toEqual(before)
    const verified = await evaluate(f.cas, first.derivation, { requireVerifiedAncestry: true }, memo)
    expect(verified.fromCache).toBe(false)
    expect({ gets, sets }).toEqual(before)
  })

  it('rejects caller-trusted shortcuts even when the named base is genuinely correct', async () => {
    const f = await fixture()
    const first = await f.compile([await f.op(1)])
    const second = await f.compile([await f.op(2)], first.derivation)
    await expect(evaluate(f.cas, second.derivation, {
      requireVerifiedAncestry: true, trustedReplayBases: [first.derivation],
    })).rejects.toThrow('REPLAY_STRICT_TRUSTED_BASE_FORBIDDEN')
    expect((await evaluate(f.cas, second.derivation, { trustedReplayBases: [first.derivation] })).outputRef).toBe(second.derivation.outputRef)
  })

  it('does not treat a signed branch rewrite as verified source computation provenance', async () => {
    const f = await fixture()
    const source = await f.compile([await f.op(1)])
    const effective: LogGenesis = { ...f.genesis, salt: new Uint8Array(16).fill(48), initialTopics: { ...f.genesis.initialTopics, counter: 70 } }
    const origin = await signBranchOrigin({
      version: 1, parentLogId: genesisLogId(f.genesis), genesisHash: effectiveGenesisHash(effective), author: f.key.publicKeyBytes,
      authorTimestampMs: 1n, nonce: new Uint8Array(16).fill(1), sourceHistoryRef: source.historyRef, sourceDerivation: source.derivation,
    }, f.key.privateKey)
    const genesis: LogGenesis = { ...effective, branch: { rootLogId: genesisLogId(f.genesis), origins: [origin] } }
    const branch = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [await f.op(2, genesis)], signedOperation: f.signedOperation })
    expect((await evaluate(f.cas, branch.derivation, {})).outputRef).toBe(branch.derivation.outputRef)
    await expect(evaluate(f.cas, branch.derivation, { requireVerifiedAncestry: true })).rejects.toThrow('REPLAY_STRICT_BRANCH_PROVENANCE_UNSUPPORTED')
  })
})
