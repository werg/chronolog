import { encodeRecord } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  DEFAULT_RUNTIME_MANIFEST, effectiveGenesisHash, generateSigningKeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin, signOperationCore,
  type ComputationResult, type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, decodeDerivationNode, putDerivationNode } from '@chronolog/records'
import { evaluateDerivation, type DerivationMemoCache } from './derivation.js'
import type { KernelOperationInput } from './kernel.js'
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
  const key = await generateSigningKeyPair()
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
    createReplayCheckpoint({ genesis, cas, inputs, signedOperation, ...(base === undefined ? {} : { base: { computation: base } }) })
  return { cas, genesis, key, op, signedOperation, compile }
}

async function evaluate(cas: ContentAddressedStore, computation: ComputationResult, replayOptions: ReplayDerivationOptions, memo?: DerivationMemoCache) {
  const sandbox = new QuickJsSandbox()
  try {
    return await evaluateDerivation({ drvRefOrHash: computation.drvRef, cas, sandbox, replayOptions, ...(memo === undefined ? {} : { memo }) })
  } finally { sandbox.dispose() }
}

describe('independent replay ancestry', () => {
  it('reproduces complete multi-step ancestry without a policy option', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2), c = await f.op(3)
    const first = await f.compile([a])
    const second = await f.compile([b], first.derivation)
    const third = await f.compile([c], second.derivation)
    expect((await evaluate(f.cas, third.derivation, {})).outputRef).toBe(third.derivation.outputRef)
    expect(third.derivation.outputRef).toBe((await f.compile([c, a, b])).derivation.outputRef)
  })

  it('rejects asserted state inputs directly and through a descendant base', async () => {
    const f = await fixture()
    const first = await f.compile([await f.op(1)])
    const descriptor = decodeDerivationNode((await f.cas.get(parseCasRef(first.derivation.drvRef)))!.bytes)
    const altered = await putDerivationNode(f.cas, { ...descriptor, inputs: [...descriptor.inputs, { name: 'state', ref: first.derivation.outputRef }] })
    const asserted = { ...first.derivation, drvRef: altered.ref }
    await expect(evaluate(f.cas, asserted, {})).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
    await expect(f.compile([], asserted)).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
    const second = await f.compile([await f.op(2)], first.derivation)
    const child = decodeDerivationNode((await f.cas.get(parseCasRef(second.derivation.drvRef)))!.bytes)
    const base = casRef(await f.cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation: asserted }), [parseCasRef(asserted.drvRef), parseCasRef(asserted.outputRef)].sort(), 'public'))
    const descendant = await putDerivationNode(f.cas, { ...child, inputs: child.inputs.map(input => input.name === 'base' ? { name: 'base', ref: base } : input) })
    await expect(evaluate(f.cas, { ...second.derivation, drvRef: descendant.ref }, {})).rejects.toThrow('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
  })

  it('ignores a foreign persistent memo entry and rejects a forged base even for empty suffixes', async () => {
    const f = await fixture()
    const first = await f.compile([await f.op(1)])
    const fakeHash = await f.cas.put(utf8('foreign asserted output'))
    const memo = { get: async () => fakeHash, set: async () => undefined }
    const actual = await evaluate(f.cas, first.derivation, {}, memo)
    expect(actual.outputRef).toBe(first.derivation.outputRef)
    expect(actual.fromCache).toBe(false)
    await expect(f.compile([], { ...first.derivation, outputRef: casRef(fakeHash) })).rejects.toThrow('REPLAY_BASE_OUTPUT_MISMATCH')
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
    await expect(evaluate(f.cas, branch.derivation, {})).rejects.toThrow('REPLAY_STRICT_BRANCH_PROVENANCE_UNSUPPORTED')
  })
})
