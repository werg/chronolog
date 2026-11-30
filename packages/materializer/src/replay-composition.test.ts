import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { decodeRecord, encodeRecord } from '@chronolog/authority'
import {
  assertValidReducersConfig, DEFAULT_RUNTIME_MANIFEST, effectiveGenesisHash, generateEd25519KeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin, signOperationCore,
  type ComputationResult, type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, ContentAddressedStore, decodeDerivationNode, derivationInput, MemoryBytesStore,
  parseCasRef, putBlobDag, putDerivationNode,
} from '@chronolog/records'
import { branchStateHash } from './branch-bootstrap.js'
import { evaluateDerivation } from './derivation.js'
import { readReplayHistory, readReplayHistoryIndex } from './history.js'
import { computeStateRoot, type KernelOperationInput } from './kernel.js'
import { encodeMaterializedCache } from './materialized-cache.js'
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
  const key = await generateEd25519KeyPair()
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
  const compile = (inputs: readonly KernelOperationInput[], base?: ReplayCheckpointBase, scope: 'state' | 'control' = 'state') =>
    createReplayCheckpoint({ genesis, cas, inputs, signedOperation, scope, ...(base === undefined ? {} : { base }) })
  return { cas, genesis, key, op, signed, signedOperation, compile }
}

function base(checkpoint: ReplayCheckpoint): ReplayCheckpointBase {
  return { computation: checkpoint.derivation, verification: 'replayed' }
}

async function removeSignedBody(cas: ContentAddressedStore, checkpoint: ReplayCheckpoint, opId: string): Promise<void> {
  const index = await readReplayHistoryIndex(cas, checkpoint.historyRef)
  let h = 0x811c9dc5
  for (let i = 0; i < opId.length; i++) { h ^= opId.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  const bucketHash = index.buckets[(h >>> 0) % 256]
  expect(bucketHash).not.toBeNull()
  const bucketNode = await cas.get(bucketHash!)
  expect(bucketNode).not.toBeNull()
  // Delete every signed-op body node linked by this bucket so readReplayHistory fails while headers remain readable.
  await cas.deleteNodes(bucketNode!.links, 'public')
  await cas.deleteNodes(bucketNode!.links, 'private')
}

async function evaluate(cas: ContentAddressedStore, computation: ComputationResult, trustedReplayBases: readonly ComputationResult[] = [], partition: 'public' | 'private' = 'public') {
  const sandbox = new QuickJsSandbox()
  try {
    return await evaluateDerivation({ drvRefOrHash: computation.drvRef, cas, sandbox, partition, replayOptions: { trustedReplayBases } })
  } finally { sandbox.dispose() }
}

describe('composed replay checkpoints', () => {
  it('reuses an unchanged verified base without signatures, replay or new CAS nodes', async () => {
    const f = await fixture()
    const a = await f.op(1)
    const first = await f.compile([a])
    await removeSignedBody(f.cas, first, bytesToHex(a.opId))
    f.signed.clear()
    const hashes = f.cas.listKnownHashes()
    const deferred: KernelOperationInput = { opId: a.opId, get core(): OperationCore { throw new Error('prefix core was read') } }
    let current = first
    for (let i = 0; i < 3; i++) {
      current = await createReplayCheckpoint({
        genesis: f.genesis, cas: f.cas, inputs: [deferred], base: base(current),
        signedOperation: async () => { throw new Error('prefix signature was requested') },
      })
      expect(current).toEqual(first)
    }
    expect(f.cas.listKnownHashes()).toEqual(hashes)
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

  it('extends a verified state and shared history without reading compacted prefix signatures or cores', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2)
    const first = await f.compile([a])
    const expected = await f.compile([b, a])
    const id = bytesToHex(a.opId)
    await removeSignedBody(f.cas, first, id)
    f.signed.delete(id)
    await expect(readReplayHistory(f.cas, first.historyRef)).rejects.toThrow()
    const deferred: KernelOperationInput = { opId: a.opId, get core(): OperationCore { throw new Error('prefix core was read') } }
    const requested: string[] = []
    const composed = await createReplayCheckpoint({
      genesis: f.genesis, cas: f.cas, inputs: [b, deferred], base: base(first),
      signedOperation: async opId => { requested.push(opId); return f.signedOperation(opId) },
    })
    expect(requested).toEqual([bytesToHex(b.opId)])
    expect(composed.cache).toEqual(expected.cache)
    expect(composed.inclusions).toEqual(expected.inclusions)
    expect(composed.historyRef).toBe(expected.historyRef)
    expect(composed.derivation.outputRef).toBe(expected.derivation.outputRef)
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(composed.derivation.drvRef)))!.bytes)
    expect(derivationInput(drv, 'base')).toBeDefined()
    expect((await readReplayHistory(f.cas, derivationInput(drv, 'operations')!)).map(entry => bytesToHex(entry.opId))).toEqual([bytesToHex(b.opId)])
    expect((await evaluate(f.cas, composed.derivation, [first.derivation])).outputRef).toBe(composed.derivation.outputRef)
    await expect(evaluate(f.cas, composed.derivation)).rejects.toThrow()
    await expect(evaluate(f.cas, composed.derivation, [{ ...first.derivation, outputRef: expected.derivation.outputRef }])).rejects.toThrow()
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

  it('requires caller-owned verification and never accepts a CAS-declared trust flag or mismatched ancestor output', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2)
    const first = await f.compile([a])
    await expect(f.compile([b], first.derivation as unknown as ReplayCheckpointBase)).rejects.toThrow('REPLAY_BASE_UNVERIFIED')
    await expect(f.compile([b], { ...base(first), verification: 'provisional' } as unknown as ReplayCheckpointBase)).rejects.toThrow('REPLAY_BASE_UNVERIFIED')
    const original = (await f.cas.get(parseCasRef(first.derivation.outputRef)))!
    const descriptor = decodeRecord<Record<string, unknown>>(original.bytes)
    const cache = { ...first.cache, topics: { ...first.cache.topics, counter: 999 } }
    const forgedCache = { ...cache, stateRoot: computeStateRoot(cache.topics, false, cache.executionState) }
    const cacheRef = casRef((await putBlobDag(f.cas, encodeMaterializedCache(forgedCache), 'public')).hash)
    const outputRef = casRef(await f.cas.put(encodeRecord({ ...descriptor, cacheRef, stateRoot: forgedCache.stateRoot }),
      original.links.map(hash => hash === parseCasRef(String(descriptor.cacheRef)) ? parseCasRef(cacheRef) : hash), 'public'))
    const forged = { ...first.derivation, outputRef }
    const composed = await f.compile([b], { computation: forged, verification: 'administrator-trusted' })
    expect(composed.cache.topics.counter).toBe(1001)
    await expect(evaluate(f.cas, composed.derivation)).rejects.toThrow('REPLAY_BASE_OUTPUT_MISMATCH')
    await expect(evaluate(f.cas, composed.derivation, [first.derivation])).rejects.toThrow('REPLAY_BASE_OUTPUT_MISMATCH')
    const memo = new Map<string, string>()
    const sandbox = new QuickJsSandbox()
    try {
      const evaluated = await evaluateDerivation({
        drvRefOrHash: composed.derivation.drvRef, cas: f.cas, sandbox, replayOptions: { trustedReplayBases: [forged] },
        memo: { get: async key => memo.get(key) ?? null, set: async (key, value) => { memo.set(key, value) } },
      })
      expect(evaluated.outputRef).toBe(composed.derivation.outputRef)
      expect(memo.size).toBe(0)
    } finally { sandbox.dispose() }
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(composed.derivation.drvRef)))!.bytes)
    const forgedBase = casRef(await f.cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation: forged, verification: 'replayed' }),
      [parseCasRef(forged.drvRef), parseCasRef(forged.outputRef)], 'public'))
    const altered = await putDerivationNode(f.cas, { ...drv, inputs: drv.inputs.map(i => i.name === 'base' ? { name: 'base', ref: forgedBase } : i) }, 'public')
    await expect(evaluate(f.cas, { ...composed.derivation, drvRef: altered.ref }, [forged])).rejects.toThrow('REPLAY_BASE_INVALID')
  })

  it('resumes raw public policy state as well as admitted application state and detects changed prefix admission', async () => {
    const f = await fixture(false, true)
    const a = await f.op(1, 1, '$admission'), b = await f.op(2)
    const first = await f.compile([a])
    expect(first.cache.topics.$admission).toBe(0)
    expect(first.opIds).toEqual([])
    const expected = await f.compile([a, b])
    await removeSignedBody(f.cas, first, bytesToHex(a.opId))
    f.signed.delete(bytesToHex(a.opId))
    const composed = await f.compile([b], base(first))
    expect(composed.cache).toEqual(expected.cache)
    expect((await evaluate(f.cas, composed.derivation, [first.derivation])).outputRef).toBe(composed.derivation.outputRef)
    const changing = await f.op(3, -1, '$admission')
    await expect(f.compile([changing], base(composed))).rejects.toThrow('REPLAY_BASE_ADMISSION_CHANGED')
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
    await expect(f.compile([earlier], base(first))).rejects.toThrow('KERNEL_FRONTIER_REWIND')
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
    let current = cut
    for (let i = 0; i < 65; i++) current = await f.compile([await f.op(3 + i)], base(current))
    await expect(evaluate(f.cas, current.derivation)).rejects.toThrow('REPLAY_BASE_DEPTH_LIMIT')
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(current.derivation.drvRef)))!.bytes)
    const boundary = decodeRecord<{ computation: ComputationResult }>((await f.cas.get(parseCasRef(derivationInput(drv, 'base')!)))!.bytes).computation
    expect((await evaluate(f.cas, current.derivation, [boundary])).outputRef).toBe(current.derivation.outputRef)
  })

  it('keeps private composition private and public control composition independently auditable', async () => {
    const f = await fixture(true)
    const secret = await f.op(1), publicOp = await f.op(2, 2, '$mounts')
    const first = await f.compile([secret, publicOp])
    const control = await f.compile([publicOp], undefined, 'control')
    const suffix = await f.op(3), publicSuffix = await f.op(4, 4, '$mounts')
    const expected = await f.compile([secret, publicOp, suffix])
    await removeSignedBody(f.cas, first, bytesToHex(secret.opId))
    f.signed.delete(bytesToHex(secret.opId))
    const composed = await f.compile([suffix], base(first))
    expect(composed.cache).toEqual(expected.cache)
    expect(f.cas.hasSync(parseCasRef(composed.historyRef), 'public')).toBe(false)
    expect((await evaluate(f.cas, composed.derivation, [first.derivation], 'private')).outputRef).toBe(composed.derivation.outputRef)
    const publicComposed = await f.compile([publicSuffix], base(control), 'control')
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
    await removeSignedBody(f.cas, first, bytesToHex(a.opId))
    f.signed.delete(bytesToHex(a.opId))
    const composed = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [b], signedOperation: f.signedOperation, base: base(first) })
    expect(composed.cache.topics.counter).toBe(10)
    expect((await evaluate(f.cas, composed.derivation, [first.derivation], 'private')).outputRef).toBe(composed.derivation.outputRef)
  })
})
