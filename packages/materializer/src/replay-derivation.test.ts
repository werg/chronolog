import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type LogGenesis, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, decodeDerivationNode, derivationInput, parseCasRef, putDerivationNode, type CasPartition } from '@chronolog/records'
import { evaluateDerivation } from './derivation.js'
import { CAS_BUILTIN_ID, QuickJsSandbox } from './quickjs-sandbox.js'
import { createReplayCheckpoint, readReplayCheckpoint } from './replay-derivation.js'
import { replayHistoryHas, replayHistoryIds } from './history.js'
import { TopicKernel, type KernelOperationInput } from './kernel.js'

async function fixture(privateLog = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const source = await cas.put(utf8(`export default { reduce(state, tx) { return {ok:true,state:state+tx.payload}; } };`), [], 'public')
  const genesis: LogGenesis = {
    version: 1, privateLog, salt: new Uint8Array(16).fill(3),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(source) }, topics: { counter: { module: 'counter' }, $mounts: { module: 'counter' } } },
      counter: 0, $mounts: 0,
    },
  }
  const key = await generateSigningKeyPair()
  const signed = new Map<string, SignedOperation>()
  async function op(n: number, visibility: 'public' | 'encrypted' = privateLog ? 'encrypted' : 'public'): Promise<KernelOperationInput> {
    const core: OperationCore = {
      version: 1, logId: genesisLogId(genesis), author: key.publicKeyBytes, operationId: `increment-${n}`, authorTimestampMs: BigInt(n),
      nonce: new Uint8Array(16).fill(n), visibility, updates: [{ topic: visibility === 'public' && privateLog ? '$mounts' : 'counter', input: n }],
      ...(visibility === 'encrypted' ? { encryptionContext: { group: 'default', epoch: 0 } } : {}),
    }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
    return { core, opId, ...(visibility === 'encrypted' ? { group: 'default', epoch: 0 } : {}) }
  }
  const signedOperation = async (id: string) => signed.get(id) ?? null
  const compile = (inputs: readonly KernelOperationInput[], scope: 'state' | 'control' = 'state') => createReplayCheckpoint({ genesis, cas, inputs, signedOperation, scope })
  return { cas, genesis, op, compile, signed, signedOperation, key }
}

async function cloneInputs(source: ContentAddressedStore, drvRef: string, partition: CasPartition): Promise<ContentAddressedStore> {
  const target = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const nodes = await source.collectSubgraph([parseCasRef(drvRef)], { allowedPartition: partition === 'private' ? 'any' : 'public', maxNodes: 10000 })
  for (const node of nodes) {
    const p = source.hasSync(node.hash, 'public') ? 'public' : 'private'
    await target.putRaw(node.hash, node.bytes, p)
  }
  return target
}

describe('checkpoint replay derivations', () => {
  it('commits exact signed history, reproduces state from the declared CAS graph, and ignores arrival order', async () => {
    const f = await fixture()
    const a = await f.op(1), b = await f.op(2)
    const result = await f.compile([b, a])
    const second = await f.compile([a, b])
    expect(second.derivation).toEqual(result.derivation)
    expect(result.snapshot.topics.counter).toBe(3)
    expect(result.opIds).toEqual([bytesToHex(a.opId), bytesToHex(b.opId)])
    const isolated = await cloneInputs(f.cas, result.derivation.drvRef, 'public')
    expect(isolated.hasSync(parseCasRef(result.derivation.outputRef))).toBe(false)
    const sandbox = new QuickJsSandbox()
    try {
      const evaluated = await evaluateDerivation({ drvRefOrHash: result.derivation.drvRef, cas: isolated, sandbox, skipMemo: true })
      expect(evaluated.outputRef).toBe(result.derivation.outputRef)
      expect(await readReplayCheckpoint(isolated, evaluated.outputRef)).toEqual(result.cache)
    } finally { sandbox.dispose() }
  })

  it('steps from an accepted state without its history: replays only later ops and stays re-derivable from CAS', async () => {
    const f = await fixture()
    const ops = [await f.op(1), await f.op(2), await f.op(3), await f.op(4), await f.op(5), await f.op(6)]
    const full = await f.compile(ops)
    const first = await f.compile(ops.slice(0, 3))
    // A snapshot-booted client: the frontier state only, and the signed later ops (none of 1..3).
    const thin = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // What a snapshot carries: the reducer code and the state's execution-state pages, no history.
    const carried = [f.genesis.initialTopics.$reducers as { imports: Record<string, string> }].flatMap(r => Object.values(r.imports))
      .concat(Object.values(first.cache.executionState))
    for (const node of await f.cas.collectSubgraph(carried.map(ref => parseCasRef(ref)), { allowedPartition: 'any', maxNodes: 10000 })) {
      await thin.putRaw(node.hash, node.bytes, f.cas.hasSync(node.hash, 'public') ? 'public' : 'private')
    }
    const later = new Map([...f.signed].filter(([id]) => !first.opIds.includes(id)))
    const signedOperation = async (id: string) => later.get(id) ?? null
    const stepped = await createReplayCheckpoint({
      genesis: f.genesis, cas: thin, inputs: ops.slice(3, 5), signedOperation, stateBase: { cache: first.cache, verification: 'admitted' },
    })
    expect(stepped.snapshot.topics.counter).toBe(15)
    const drv = decodeDerivationNode((await thin.get(parseCasRef(stepped.derivation.drvRef)))!.bytes)
    expect(derivationInput(drv, 'state')).toBeDefined()
    expect(derivationInput(drv, 'base')).toBeUndefined()
    expect(derivationInput(drv, 'history')).toBe(derivationInput(drv, 'operations'))
    // A later checkpoint chains on the state-based one; the covered ids still count as prior.
    const chained = await createReplayCheckpoint({
      genesis: f.genesis, cas: thin, inputs: [ops[5]!], signedOperation, base: { computation: stepped.derivation, verification: 'replayed' },
    })
    expect(chained.snapshot.stateRoot).toBe(full.snapshot.stateRoot)
    // The chained step carries the state forward next to its base: coverage is read in one hop.
    const chainedDrv = decodeDerivationNode((await thin.get(parseCasRef(chained.derivation.drvRef)))!.bytes)
    expect(derivationInput(chainedDrv, 'state')).toBe(derivationInput(drv, 'state'))
    expect(derivationInput(chainedDrv, 'base')).toBeDefined()
    // An op the accepted state already covers is never applied twice.
    const again = await createReplayCheckpoint({
      genesis: f.genesis, cas: thin, inputs: [ops[1]!], signedOperation: f.signedOperation, base: { computation: chained.derivation, verification: 'replayed' },
    })
    expect(again.snapshot.stateRoot).toBe(full.snapshot.stateRoot)
    // Anyone re-derives each step from its declared CAS graph alone.
    for (const step of [stepped, chained]) {
      const isolated = await cloneInputs(thin, step.derivation.drvRef, 'public')
      const sandbox = new QuickJsSandbox()
      try {
        expect((await evaluateDerivation({ drvRefOrHash: step.derivation.drvRef, cas: isolated, sandbox, skipMemo: true })).outputRef).toBe(step.derivation.outputRef)
      } finally { sandbox.dispose() }
    }
    // A forged state (root that does not match its topics) is refused.
    await expect(createReplayCheckpoint({
      genesis: f.genesis, cas: thin, inputs: ops.slice(3, 5), signedOperation,
      stateBase: { cache: { ...first.cache, topics: { ...first.cache.topics, counter: 99 } }, verification: 'admitted' },
    })).rejects.toThrow('REPLAY_STATE_BASE_INVALID')
  })

  it('refuses unsigned history and verifies each original signature', async () => {
    const f = await fixture()
    const a = await f.op(1)
    const id = bytesToHex(a.opId)
    const signed = f.signed.get(id)!
    f.signed.delete(id)
    await expect(f.compile([a])).rejects.toThrow('REPLAY_SIGNED_OPERATION_MISSING')
    f.signed.set(id, { ...signed, signature: new Uint8Array(3309) })
    await expect(f.compile([a])).rejects.toThrow()
  })

  it('compiles a settled live replay without rerunning reducers and retains actual CAS reads', async () => {
    const f = await fixture()
    const hiddenDependency = await f.cas.put(utf8('runtime-only dependency'), [], 'public')
    const source = await f.cas.put(utf8(`import { get } from 'chronolog:cas';
      export default { reduce(state) { return {ok:true,state:state + JSON.parse(get('${hiddenDependency}')).bytesHex.length}; } };`), [], 'public')
    const genesis: LogGenesis = { ...f.genesis, initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST, builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:cas': CAS_BUILTIN_ID } }, imports: { counter: casRef(source) }, topics: { counter: { module: 'counter' } } }, counter: 0,
    } }
    const core = { ...(await f.op(1)).core, logId: genesisLogId(genesis) }
    const signed = await signOperationCore(core, f.key.privateKey)
    const input = { core, opId: operationIdDigest(signed.coreBytes) }
    const kernel = new TopicKernel({ genesis, cas: f.cas })
    const sandbox = new QuickJsSandbox()
    try {
      await kernel.materialize([input])
      expect(kernel.gcRoots().has(hiddenDependency)).toBe(true)
      resetPerfCounters()
      const result = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [input], signedOperation: async () => signed, materialized: kernel })
      expect(perfCounters()['vm.reduce'] ?? 0).toBe(0)
      const isolated = await cloneInputs(f.cas, result.derivation.drvRef, 'public')
      expect(await isolated.get(hiddenDependency, 'public')).not.toBeNull()
      const replayed = await evaluateDerivation({ drvRefOrHash: result.derivation.drvRef, cas: isolated, sandbox, skipMemo: true })
      expect(replayed.outputRef).toBe(result.derivation.outputRef)
      expect(await readReplayCheckpoint(isolated, replayed.outputRef)).toEqual(result.cache)
    } finally { kernel.dispose(); sandbox.dispose() }
  })

  it('declares retained resources even when no reducer reads them and ignores unrelated evaluator CAS contents', async () => {
    const f = await fixture()
    const attachment = await f.cas.put(utf8('retained attachment'), [], 'public')
    const laterBytes = utf8('resource that arrives after the checkpoint')
    const separate = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const later = await separate.put(laterBytes, [], 'public')
    const genesis = { ...f.genesis, initialTopics: { ...f.genesis.initialTopics, attachment: casRef(attachment), later: casRef(later) } }
    const result = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [], signedOperation: f.signedOperation })
    const isolated = await cloneInputs(f.cas, result.derivation.drvRef, 'public')
    expect(await isolated.get(attachment, 'public')).not.toBeNull()
    await isolated.put(laterBytes, [], 'public')
    const sandbox = new QuickJsSandbox()
    try {
      const evaluated = await evaluateDerivation({ drvRefOrHash: result.derivation.drvRef, cas: isolated, sandbox, skipMemo: true })
      expect(evaluated.outputRef).toBe(result.derivation.outputRef)
    } finally { sandbox.dispose() }
  })

  it('rejects altered history metadata', async () => {
    const f = await fixture()
    const result = await f.compile([await f.op(1)])
    const drv = decodeDerivationNode((await f.cas.get(parseCasRef(result.derivation.drvRef)))!.bytes)
    const historyNode = (await f.cas.get(parseCasRef(derivationInput(drv, 'history')!)))!
    // Coverage membership reads only the root and one bucket page.
    expect(await replayHistoryIds(f.cas, derivationInput(drv, 'history')!)).toEqual(result.opIds)
    expect(await replayHistoryHas(f.cas, derivationInput(drv, 'history')!, result.opIds[0]!)).toBe(true)
    expect(await replayHistoryHas(f.cas, derivationInput(drv, 'history')!, 'ab'.repeat(32))).toBe(false)
    const descriptor = decodeCanonicalCbor(historyNode.bytes, DEFAULT_DECODE_LIMITS) as [string, bigint, [bigint, Uint8Array][], readonly Uint8Array[]]
    const [bucketIndex, bucketHashBytes] = descriptor[2][0]!
    const bucketNode = (await f.cas.get(bytesToHex(bucketHashBytes), 'public'))!
    const bucketRaw = decodeCanonicalCbor(bucketNode.bytes, DEFAULT_DECODE_LIMITS) as [string, [Uint8Array, Uint8Array, bigint, Uint8Array, Uint8Array][]]
    bucketRaw[1][0]![1] = hexToBytes('f'.repeat(64))
    const tamperedBucket = await f.cas.put(encodeCanonicalCbor(bucketRaw), bucketNode.links, 'public')
    const history = casRef(await f.cas.put(
      encodeCanonicalCbor([descriptor[0], descriptor[1], [[bucketIndex, hexToBytes(tamperedBucket)]], descriptor[3]]),
      [tamperedBucket, ...descriptor[3].map(bytesToHex)],
      'public',
    ))
    const altered = await putDerivationNode(f.cas, { ...drv, inputs: drv.inputs.map(i => i.name === 'history' || i.name === 'operations' ? { name: i.name, ref: history } : i) }, 'public')
    const sandbox = new QuickJsSandbox()
    try {
      await expect(evaluateDerivation({ drvRefOrHash: altered.ref, cas: f.cas, sandbox })).rejects.toThrow('REPLAY_HISTORY_INVALID')
    } finally { sandbox.dispose() }
  })

  it('keeps private exact history private and makes public control provenance independently replayable', async () => {
    const f = await fixture(true)
    const secret = await f.op(1), publicOp = await f.op(2, 'public')
    const full = await f.compile([secret, publicOp])
    expect(f.cas.hasSync(parseCasRef(full.derivation.drvRef), 'public')).toBe(false)
    expect(f.cas.hasSync(parseCasRef(full.historyRef), 'public')).toBe(false)
    const fullInputs = await cloneInputs(f.cas, full.derivation.drvRef, 'private')
    const fullSandbox = new QuickJsSandbox()
    const restored = new TopicKernel({ genesis: f.genesis, cas: fullInputs })
    try {
      const evaluated = await evaluateDerivation({ drvRefOrHash: full.derivation.drvRef, cas: fullInputs, sandbox: fullSandbox, partition: 'private' })
      const cache = await readReplayCheckpoint(fullInputs, evaluated.outputRef, 'private')
      expect(fullInputs.hasSync(parseCasRef(cache.executionState.public!), 'public')).toBe(true)
      expect(fullInputs.hasSync(parseCasRef(cache.executionState.default!), 'public')).toBe(false)
      await restored.bootstrapFromCheckpoint(cache)
      expect(restored.opOutcome(bytesToHex(publicOp.opId))).toBe('accepted')
      expect(restored.opOutcome(bytesToHex(secret.opId))).toBe('accepted')
      expect(full.snapshot).toMatchObject(restored.snapshot())
    } finally { fullSandbox.dispose(); restored.dispose() }
    const control = await f.compile([publicOp], 'control')
    expect(control.snapshot.topics.counter).toBeUndefined()
    expect(control.snapshot.topics.$mounts).toBe(2)
    const nodes = await f.cas.collectSubgraph([parseCasRef(control.derivation.drvRef)], { allowedPartition: 'public' })
    const text = nodes.map(n => new TextDecoder().decode(n.bytes)).join('')
    expect(text.includes(bytesToHex(secret.opId))).toBe(false)
    const isolated = await cloneInputs(f.cas, control.derivation.drvRef, 'public')
    const sandbox = new QuickJsSandbox()
    try {
      expect((await evaluateDerivation({ drvRefOrHash: control.derivation.drvRef, cas: isolated, sandbox })).outputRef).toBe(control.derivation.outputRef)
    } finally { sandbox.dispose() }
    await expect(f.compile([secret], 'control')).rejects.toThrow('REPLAY_CONTROL_PRIVATE_OPERATION')
  })
})
