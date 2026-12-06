import type { ReplayPartition } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, utf8 } from '@chronolog/canonical'
import { encodeRecord } from '@chronolog/authority'
import {
  assertValidReducersConfig, DEFAULT_RUNTIME_MANIFEST, effectiveGenesisHash, generateSigningKeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin, signOperationCore,
  type ComputationResult, type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, ContentAddressedStore, decodeDerivationNode, derivationInput, MemoryBytesStore,
  parseCasRef, putDerivationNode,
} from '@chronolog/records'
import { branchStateHash } from './branch-bootstrap.js'
import { evaluateDerivation } from './derivation.js'
import { readReplayHistoryIndex } from './history.js'
import type { KernelOperationInput } from './kernel.js'
import { CAS_BUILTIN_ID, QuickJsSandbox } from './quickjs-sandbox.js'
import { createReplayCheckpoint, type ReplayCheckpoint, type ReplayCheckpointBase } from './replay-derivation.js'

async function fixture(privateLog = false, policy = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = await cas.put(utf8('export default { reduce(state, tx) { return { ok: true, state: (state ?? 0) + tx.payload }; } };'), [], 'public')
  const admission = policy ? await cas.put(utf8(`export default {
    reduce(state, tx) { return { ok: true, state: state + tx.payload }; },
    authorize() { return { ok: true }; },
    admit(state, tx) { return { excludedOpIds: state > 0 && tx.ops.length > 0 ? [tx.ops[0].opId] : [] }; }
  };`), [], 'public') : null
  const genesis: LogGenesis = {
    version: 1, privateLog, salt: new Uint8Array(16).fill(22),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(module) }, topics: {
        counter: { module: 'counter' }, $mounts: { module: 'counter' }, ...(admission === null ? {} : { $admission: { module: casRef(admission) } }),
      } }, counter: 0, $mounts: 0, ...(admission === null ? {} : { $admission: 0 }),
    },
  }
  const key = await generateSigningKeyPair()
  const signed = new Map<string, SignedOperation>()
  async function op(time: number, amount = time, topic = 'counter', origin = genesis): Promise<KernelOperationInput> {
    const visibility = privateLog && !topic.startsWith('$') ? 'encrypted' : 'public'
    const core: OperationCore = {
      version: 1, logId: genesisLogId(origin), author: key.publicKeyBytes,
      operationId: `op-${time}-${topic}`, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time),
      visibility, updates: [{ topic, input: amount }],
      ...(visibility === 'encrypted' ? { encryptionContext: { group: 'default', epoch: 0 } } : {}),
    }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
    return { core, opId, ...core.encryptionContext }
  }
  const signedOperation = async (id: string) => signed.get(id) ?? null
  const compile = (inputs: readonly KernelOperationInput[], base?: ReplayCheckpointBase, scope: ReplayPartition = 'log') =>
    createReplayCheckpoint({ genesis, cas, inputs, signedOperation, partition: scope, ...(base === undefined ? {} : { base }) })
  return { cas, genesis, key, op, signed, signedOperation, compile }
}

function base(checkpoint: ReplayCheckpoint): ReplayCheckpointBase {
  return { computation: checkpoint.derivation }
}

async function removeSignedBody(cas: ContentAddressedStore, checkpoint: ReplayCheckpoint, opId: string): Promise<void> {
  const index = await readReplayHistoryIndex(cas, checkpoint.historyRef)
  expect(index.ops).not.toBeNull()
  // Walk the op map down to the leaf holding `opId`; its links are the signed-op body nodes.
  let hash = index.ops!
  for (let depth = 0; ; depth++) {
    const node = await cas.get(hash)
    expect(node).not.toBeNull()
    const raw = assertCanonicalCbor(node!.bytes, DEFAULT_DECODE_LIMITS) as unknown[]
    if (raw[2] === 0n) {
      // Delete every body this leaf links so readReplayHistory fails while headers remain readable.
      await cas.deleteNodes(node!.links, 'public')
      await cas.deleteNodes(node!.links, 'private')
      return
    }
    const child = (raw[3] as [bigint, Uint8Array, bigint][]).find(([nibble]) => nibble === BigInt(parseInt(opId[depth]!, 16)))
    expect(child).toBeDefined()
    hash = bytesToHex(child![1])
  }
}

async function evaluate(cas: ContentAddressedStore, computation: ComputationResult, partition: 'public' | 'private' = 'public') {
  const sandbox = new QuickJsSandbox()
  try {
    return await evaluateDerivation({ drvRefOrHash: computation.drvRef, cas, sandbox, partition })
  } finally { sandbox.dispose() }
}

describe('composed replay checkpoints', () => {
  it('does not reuse a checkpoint after original signed history is lost', async () => {
    const f = await fixture()
    const a = await f.op(1)
    const first = await f.compile([a])
    await removeSignedBody(f.cas, first, bytesToHex(a.opId))
    f.signed.clear()
    await expect(f.compile([], base(first))).rejects.toThrow('MISSING_DEPENDENCY')
  })

  it('keeps changed evidence and pinned frontiers distinct even without new operations', async () => {
    const f = await fixture()
    const a = await f.op(1)
    const first = await f.compile([a])
    const evidence = [{ kind: 'test-context', payload: null, data: null }]
    const changed = await createReplayCheckpoint({
      genesis: f.genesis, cas: f.cas, inputs: [], signedOperation: f.signedOperation, base: base(first), evidence,
    })
    expect(changed.derivation.drvRef).not.toBe(first.derivation.drvRef)
    expect(changed.cache).toEqual(first.cache)
    expect(await f.compile([], base(changed))).toEqual(changed)
    const pinned = await createReplayCheckpoint({
      genesis: f.genesis, cas: f.cas, inputs: [], signedOperation: f.signedOperation, base: base(first),
      pinnedFrontier: { closedThroughMs: 1n, stateRoot: first.cache.stateRoot, historyDigest: first.cache.historyDigest, includedOpIds: first.opIds },
    })
    expect(pinned.derivation.drvRef).not.toBe(first.derivation.drvRef)
    expect(pinned.derivation.drvRef).not.toBe(changed.derivation.drvRef)
    expect(pinned.cache).toEqual(first.cache)
    expect(await f.compile([], base(pinned))).toEqual(pinned)
  })

  it('recursively verifies every ancestor when no external base trust is supplied', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2), c = await f.op(3)
    const first = await f.compile([a])
    const second = await f.compile([b], base(first))
    const third = await f.compile([c], base(second))
    const full = await f.compile([c, a, b])
    expect(third.cache).toEqual(full.cache)
    expect(third.historyRef).toBe(full.historyRef)
    expect((await evaluate(f.cas, third.derivation)).outputRef).toBe(third.derivation.outputRef)
  })

  it('never accepts a caller label, forged ancestor output, or CAS-declared trust flag', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2)
    const first = await f.compile([a])
    await expect(f.compile([b], first.derivation as unknown as ReplayCheckpointBase)).rejects.toThrow('REPLAY_BASE_INVALID')
    await expect(f.compile([b], { ...base(first), verification: 'replayed' } as unknown as ReplayCheckpointBase)).rejects.toThrow('REPLAY_BASE_INVALID')
    const forged = { ...first.derivation, outputRef: casRef('ab'.repeat(32)) }
    await expect(f.compile([b], { computation: forged })).rejects.toThrow('REPLAY_BASE_OUTPUT_MISMATCH')
    const composed = await f.compile([b], base(first))
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(composed.derivation.drvRef)))!.bytes)
    const forgedBase = casRef(await f.cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation: first.derivation, verification: 'replayed' }),
      [parseCasRef(first.derivation.drvRef), parseCasRef(first.derivation.outputRef)], 'public'))
    const altered = await putDerivationNode(f.cas, { ...drv, inputs: drv.inputs.map(i => i.name === 'base' ? { name: 'base', ref: forgedBase } : i) }, 'public')
    await expect(evaluate(f.cas, { ...composed.derivation, drvRef: altered.ref })).rejects.toThrow('REPLAY_BASE_INVALID')
  })

  it('resumes raw public policy state as well as admitted application state and detects changed prefix admission', async () => {
    const f = await fixture(false, true)
    const a = await f.op(1, 1, '$admission'), b = await f.op(2)
    const first = await f.compile([a])
    expect(first.cache.topics.$admission).toBe(0)
    expect(first.opIds).toEqual([])
    const expected = await f.compile([a, b])
    const composed = await f.compile([b], base(first))
    expect(composed.cache).toEqual(expected.cache)
    expect((await evaluate(f.cas, composed.derivation)).outputRef).toBe(composed.derivation.outputRef)
    const changing = await f.op(3, -1, '$admission')
    expect((await f.compile([changing], base(composed))).cache).toEqual((await f.compile([a, b, changing])).cache)
  })

  it('falls back to full replay for late facts when signed inputs remain available, and rejects an unauditable rewind', async () => {
    const f = await fixture()
    const later = await f.op(2), earlier = await f.op(1)
    const first = await f.compile([later])
    // The complete signed fact callback is sufficient even after its audit body was evicted.
    await removeSignedBody(f.cas, first, bytesToHex(later.opId))
    const composed = await f.compile([earlier], base(first))
    const full = await f.compile([later, earlier])
    expect(composed.derivation).toEqual(full.derivation)
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(composed.derivation.drvRef)))!.bytes)
    expect(derivationInput(drv, 'base')).toBeUndefined()
    await removeSignedBody(f.cas, first, bytesToHex(later.opId))
    f.signed.delete(bytesToHex(later.opId))
    await expect(f.compile([earlier], base(first))).rejects.toThrow('MISSING_DEPENDENCY')
  })

  it('suspends for a missing admission dependency instead of treating its policy as absent', async () => {
    const f = await fixture()
    const dependency = await f.cas.put(utf8('required admission input'), [], 'public')
    const admission = await f.cas.put(utf8(`import { get } from 'chronolog:cas'; export default {
      authorize() { return { ok: true }; },
      admit(_state, tx) { get('${dependency}'); return { excludedOpIds: tx.ops.map(op => op.opId) }; }
    };`), [], 'public')
    const config = assertValidReducersConfig(f.genesis.initialTopics.$reducers)
    const genesis: LogGenesis = { ...f.genesis, initialTopics: { ...f.genesis.initialTopics, $admission: 0, $reducers: {
      ...config, runtime: { ...config.runtime, builtins: { ...config.runtime.builtins, 'chronolog:cas': CAS_BUILTIN_ID } },
      topics: { ...config.topics, $admission: { module: casRef(admission) } },
    } } }
    const a = await f.op(1, 1, 'counter', genesis), b = await f.op(2, 2, 'counter', genesis)
    const first = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [a], signedOperation: f.signedOperation })
    expect(first.opIds).toEqual([])
    await f.cas.deleteNodes([dependency], 'public')
    await expect(createReplayCheckpoint({ genesis, cas: f.cas, inputs: [b], signedOperation: f.signedOperation, base: base(first) }))
      .rejects.toThrow(`MISSING_DEPENDENCY:cas/${dependency}`)
  })

  it('fully replays a cutoff before the base and bounds recursive audit depth', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2)
    const first = await f.compile([a, b])
    const cut = await createReplayCheckpoint({ genesis: f.genesis, cas: f.cas, inputs: [], signedOperation: f.signedOperation, base: base(first), throughMs: 1n })
    expect(cut.derivation).toEqual((await f.compile([a])).derivation)
    const empty = await f.compile([])
    let current = cut.derivation
    const emptyDrv = decodeDerivationNode((await f.cas.get(parseCasRef(empty.derivation.drvRef)))!.bytes)
    const firstDrv = decodeDerivationNode((await f.cas.get(parseCasRef(cut.derivation.drvRef)))!.bytes)
    for (let i = 0; i < 65; i++) {
      const baseRef = casRef(await f.cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation: current }), [parseCasRef(current.drvRef), parseCasRef(current.outputRef)].sort(), 'public'))
      const drv = await putDerivationNode(f.cas, { ...firstDrv, inputs: firstDrv.inputs.map(input => input.name === 'operations' ? { name: 'operations', ref: derivationInput(emptyDrv, 'operations')! } : input).concat([{ name: 'base', ref: baseRef }]) }, 'public')
      current = { ...cut.derivation, drvRef: drv.ref }
    }
    await expect(evaluate(f.cas, current)).rejects.toThrow('REPLAY_BASE_DEPTH_LIMIT')
  })

  it('keeps private composition private and public control composition independently auditable', async () => {
    const f = await fixture(true)
    const secret = await f.op(1), publicOp = await f.op(2, 2, '$mounts')
    const first = await f.compile([secret, publicOp])
    const control = await f.compile([publicOp], undefined, 'public')
    const suffix = await f.op(3), publicSuffix = await f.op(4, 4, '$mounts')
    const expected = await f.compile([secret, publicOp, suffix])
    const composed = await f.compile([suffix], base(first))
    expect(composed.cache).toEqual(expected.cache)
    expect(f.cas.hasSync(parseCasRef(composed.historyRef), 'public')).toBe(false)
    expect((await evaluate(f.cas, composed.derivation, 'private')).outputRef).toBe(composed.derivation.outputRef)
    const publicComposed = await f.compile([publicSuffix], base(control), 'public')
    expect((await evaluate(f.cas, publicComposed.derivation)).outputRef).toBe(publicComposed.derivation.outputRef)
    const nodes = await f.cas.collectSubgraph([parseCasRef(publicComposed.derivation.drvRef), parseCasRef(publicComposed.derivation.outputRef)], { allowedPartition: 'public' })
    const text = nodes.map(node => new TextDecoder().decode(node.bytes)).join('')
    expect(text).not.toContain(bytesToHex(secret.opId))
    expect(text).not.toContain(bytesToHex(suffix.opId))
  })

  it('resumes a private branch from complete base state without decrypting its old origin bootstrap again', async () => {
    const f = await fixture(true)
    const source = await f.compile([])
    const bootstrap = await f.cas.put(utf8('opaque encrypted origin'), [], 'public')
    const { counter: _counter, ...publicTopics } = f.genesis.initialTopics
    const origin: LogGenesis = { ...f.genesis, salt: new Uint8Array(16).fill(44), initialTopics: { ...publicTopics, $branches: {
      bootstrap: { default: { ref: casRef(bootstrap), stateHash: branchStateHash({ counter: 7 }), keyCommitment: 'ab'.repeat(32) } },
    } } }
    const signedOrigin = await signBranchOrigin({
      version: 1, parentLogId: genesisLogId(f.genesis), genesisHash: effectiveGenesisHash(origin), author: f.key.publicKeyBytes,
      authorTimestampMs: 0n, nonce: new Uint8Array(16).fill(1), sourceHistoryRef: source.historyRef, sourceDerivation: source.derivation,
    }, f.key.privateKey)
    const genesis: LogGenesis = { ...origin, branch: { rootLogId: genesisLogId(f.genesis), origins: [signedOrigin] } }
    const a = await f.op(1, 1, 'counter', genesis), b = await f.op(2, 2, 'counter', genesis)
    const first = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [a], signedOperation: f.signedOperation,
      branchInitialState: { topics: { counter: 7 }, executionState: {} } })
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(first.derivation.drvRef)))!.bytes)
    await f.cas.deleteNodes([parseCasRef(derivationInput(drv, 'origin')!)], 'private')
    await expect(createReplayCheckpoint({ genesis, cas: f.cas, inputs: [b], signedOperation: f.signedOperation, base: base(first) }))
      .rejects.toThrow('REPLAY_STRICT_BRANCH_PROVENANCE_UNSUPPORTED')
  })
})
