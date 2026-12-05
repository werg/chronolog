import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  DEFAULT_RUNTIME_MANIFEST, effectiveGenesisHash, generateSigningKeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin,
   type LogGenesis, type OperationCore,
} from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { branchStateHash } from './branch-bootstrap.js'
import { commitExecutionPartition, executionHandle, readExecutionPartitionSync, type OpExecutionEntry } from './execution-state.js'
import { TopicKernel, type KernelOperationInput, type TopicKernelOptions } from './kernel.js'

const GROUP = 'b'.repeat(64)
const kernels: TopicKernel[] = []
afterEach(() => { for (const kernel of kernels.splice(0)) kernel.dispose() })
const open = (options: TopicKernelOptions): TopicKernel => {
  const kernel = new TopicKernel(options)
  kernels.push(kernel)
  return kernel
}

async function fixture(privateLog = true) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const module = casRef(await cas.put(utf8(`export default {
    reduce(state, tx) { return {ok:true,state:(state ?? 0) + tx.payload}; },
    query(state, input, ctx) { return input === null ? state : ctx.opOutcome(input); }
  };`), [], 'public'))
  const genesis: LogGenesis = {
    version: 1, privateLog, salt: new Uint8Array(16).fill(1),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65536, maxUpdatesPerOp: 16, maxFuel: 300000 },
    initialTopics: {
      $reducers: {
        runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: {},
        topics: { $mounts: { module }, notes: { module }, elsewhere: { module, group: GROUP } },
      },
      $keys: { groups: { default: { policy: { maxOpsPerEpoch: 2 } } } },
      $mounts: 0, notes: 0, elsewhere: 0,
    },
  }
  const author = await generateSigningKeyPair()
  function op(logId: Uint8Array, id: string, time: bigint, topic: string, extra: Partial<OperationCore> = {}): KernelOperationInput {
    const encrypted = privateLog && !topic.startsWith('$')
    const group = topic === 'elsewhere' ? GROUP : 'default'
    const core: OperationCore = {
      version: 1, logId, author: author.publicKeyBytes, operationId: id, authorTimestampMs: time,
      nonce: new Uint8Array(16).fill(1), visibility: encrypted ? 'encrypted' : 'public',
      ...(encrypted ? { encryptionContext: { group, epoch: 0 } } : {}),
      updates: [{ topic, input: 1 }], ...extra,
    }
    return { core, opId: operationIdDigest(core), ...(encrypted ? { group, epoch: 0 } : {}) }
  }
  return { store, cas, genesis, author, op }
}

describe('committed partitioned execution state', () => {
  it('keeps public and group author registers independent and restores guards and signed epoch budgets without old operations', async () => {
    const f = await fixture()
    const full = open({ genesis: f.genesis, cas: f.cas })
    const own = f.op(full.logId, 'own', 1n, 'notes')
    const other = f.op(full.logId, 'other', 2n, 'elsewhere')
    const control = f.op(full.logId, 'control', 3n, '$mounts')
    await full.materialize([own, other])
    const privateRoots = full.executionState
    await full.materialize([control, other, own])
    expect(full.executionState.default).toBe(privateRoots.default)
    expect(full.executionState[GROUP]).toBe(privateRoots[GROUP])
    const author = bytesToHex(f.author.publicKeyBytes)
    expect(full.authorLastOpId(author, { group: 'default' })).toBe(bytesToHex(control.opId))
    expect(full.authorLastOpId(author, { group: GROUP })).toBe(bytesToHex(control.opId))
    const blind = open({ genesis: f.genesis, cas: f.cas, blindHostMode: true })
    await blind.materialize([control])
    expect(blind.partitionRoots().public).toEqual(full.partitionRoots().public)
    expect(blind.opOutcome(bytesToHex(own.opId))).toBeNull()

    const restored = open({ genesis: f.genesis, cas: f.cas })
    expect(await restored.restoreVerifiedFrontier(full.exportVerifiedFrontier())).toBe(true)
    const guarded = f.op(full.logId, 'guarded', 4n, 'notes', { assumptions: { checks: [
      { kind: 'op_accepted', opId: bytesToHex(own.opId) },
      { kind: 'topic_revision', topic: 'notes', lastOpId: bytesToHex(own.opId) },
      { kind: 'author_last_op', lastOpId: bytesToHex(control.opId) },
    ], onFailed: 'reject' } })
    // A transport hint is never allowed to change which baseline partition represents an input.
    await restored.materialize([{ ...own, group: GROUP }, other, control, guarded])
    expect(restored.outcomes.map(outcome => [outcome.operationId, outcome.outcome])).toEqual([['guarded', 'accepted']])
    expect(restored.epochOperationCount(full.logIdHex, 'default', 0)).toBe(2)
    const exhausted = f.op(full.logId, 'exhausted', 5n, 'notes')
    const beforeRejected = restored.snapshot().stateRoot
    await restored.materialize([guarded, exhausted])
    expect(restored.outcomeOf(bytesToHex(exhausted.opId))?.rejectionCode).toBe('epoch_op_budget_exhausted')
    expect(restored.topic('notes')).toBe(2)
    // Rejection receipts are consensus state even when no application topic changes.
    expect(restored.snapshot().stateRoot).not.toBe(beforeRejected)
    await full.materialize([exhausted, own, guarded, other, control])
    expect(restored.snapshot()).toEqual(full.snapshot())
  })

  it('hydrates only addressed receipt buckets, leaving unrelated missing buckets independent', async () => {
    const f = await fixture(false)
    const author = bytesToHex(f.author.publicKeyBytes)
    const ops: Record<string, OpExecutionEntry> = {}
    const id = (n: number): string => n.toString(16).padStart(64, '0')
    for (let n = 0; n < 512; n++) ops[id(n)] = {
      receipt: {
        outcome: 'accepted', code: null,
        stamp: { generation: 0, opId: id(n), author, authorTimestampMs: String(n) },
        topics: ['notes'], logId: bytesToHex(genesisLogId(f.genesis)), operationId: `seed-${n}`,
        requestKey: executionHandle(bytesToHex(genesisLogId(f.genesis)), 'public', author, `seed-${n}`),
      },
    }
    const executionState = await commitExecutionPartition(f.cas, {}, 'public', { ops })
    const desc = readExecutionPartitionSync(f.cas, executionState.public!, 'public')
    const rootNode = (await f.cas.get(parseCasRef(desc.opsRoot!), 'public'))!
    // Pick a bucket that does NOT contain id(0) and find an id inside that bucket.
    const coldCheck = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await coldCheck.putRaw(parseCasRef(executionState.public!), (await f.cas.getRaw(parseCasRef(executionState.public!), 'public'))!, 'public')
    await coldCheck.putRaw(parseCasRef(desc.opsRoot!), (await f.cas.getRaw(parseCasRef(desc.opsRoot!), 'public'))!, 'public')
    let missingHash = ''
    let missingId = ''
    const keepId = id(0)
    // Find the bucket hash for id(511) by letting read fail on empty cold store.
    const probeKernel = open({ genesis: { ...f.genesis, executionState }, cas: coldCheck })
    await coldCheck.putRaw(parseCasRef((f.genesis.initialTopics.$reducers as { topics: { notes: { module: string } } }).topics.notes.module), (await f.cas.getRaw(parseCasRef((f.genesis.initialTopics.$reducers as { topics: { notes: { module: string } } }).topics.notes.module), 'public'))!, 'public')
    let zeroBucket = ''
    try { await probeKernel.query('notes', keepId) } catch (e) { zeroBucket = (e as { hash: string }).hash }
    for (let n = 511; n >= 1; n--) {
      try { await probeKernel.query('notes', id(n)) } catch (e) {
        const h = (e as { hash: string }).hash
        if (h !== zeroBucket) { missingHash = h; missingId = id(n); break }
      }
    }
    expect(rootNode.links).toContain(missingHash)
    const missingBytes = (await f.cas.getRaw(missingHash, 'public'))!
    await f.store.delete(`cas/pub/${missingHash}`)
    let reads = 0
    const cold = new ContentAddressedStore({ store: {
      get: async key => { reads++; return f.store.get(key) },
      put: (key, bytes) => f.store.put(key, bytes),
    } })
    const kernel = open({ genesis: { ...f.genesis, executionState }, cas: cold })
    expect(reads).toBe(0)
    expect(await kernel.query('notes', keepId)).toBe('accepted')
    expect(reads).toBeLessThan(20)
    await expect(kernel.query('notes', missingId)).rejects.toMatchObject({ name: 'MissingDependencyError', hash: missingHash })
    await cold.putRaw(missingHash, missingBytes, 'public')
    expect(await kernel.query('notes', missingId)).toBe('accepted')
  })

  it('accepts an authenticated private execution seed with no copied application topics', async () => {
    const f = await fixture()
    const inherited = 'e'.repeat(64)
    const author = bytesToHex(f.author.publicKeyBytes)
    const executionState = await commitExecutionPartition(f.cas, {}, 'default', {
      ops: { [inherited]: {} },
      authorHeads: { [author]: { generation: 0, opId: inherited, author, authorTimestampMs: '10' } },
    })
    const bootstrap = casRef(await f.cas.put(utf8('authenticated encrypted origin payload'), [], 'public'))
    const { notes: _notes, elsewhere: _elsewhere, ...control } = f.genesis.initialTopics
    const base: LogGenesis = { ...f.genesis, initialTopics: { ...control, $branches: {
      bootstrap: { default: { ref: bootstrap, stateHash: branchStateHash({}, executionState.default), keyCommitment: 'f'.repeat(64) } },
    } } }
    const signed = await signBranchOrigin({
      version: 1, parentLogId: genesisLogId(f.genesis), author: f.author.publicKeyBytes,
      authorTimestampMs: 100n, nonce: new Uint8Array(16), genesisHash: effectiveGenesisHash(base),
      sourceHistoryRef: casRef('1'.repeat(64)),
      sourceDerivation: { drvRef: casRef('2'.repeat(64)), outputRef: casRef('3'.repeat(64)), runtime: 'chronolog/replay/v1' },
    }, f.author.privateKey)
    const genesis = { ...base, branch: { rootLogId: genesisLogId(f.genesis), origins: [signed] } }
    const kernel = open({ genesis, cas: f.cas, branchInitialState: { topics: {}, executionState } })
    expect(kernel.pendingDependencies).toEqual([])
    expect(kernel.authorLastOpId(author)).toBe(inherited)
    const controlOp = f.op(kernel.logId, 'child-public', 7n, '$mounts')
    const input = f.op(kernel.logId, 'first', 8n, 'notes', { assumptions: {
      checks: [{ kind: 'author_last_op', lastOpId: bytesToHex(controlOp.opId) }],
    } })
    await kernel.materialize([controlOp])
    // The child starts after its seed even when a newly admitted signed timestamp precedes the
    // inherited author's timestamp. Public writes do not need to relabel a private partition.
    expect(kernel.executionState.default).toBe(executionState.default)
    expect(kernel.authorLastOpId(author)).toBe(bytesToHex(controlOp.opId))
    expect((await kernel.materialize([controlOp, input])).outcomes[1]?.outcome).toBe('accepted')
    expect(kernel.topic('notes')).toBe(1)
  })

  it('retains complete public application state on a host replica and rejects execution-root substitution', async () => {
    const f = await fixture(false)
    const full = open({ genesis: f.genesis, cas: f.cas })
    const input = f.op(full.logId, 'public-app', 1n, 'notes')
    await full.materialize([input])
    const blind = open({ genesis: f.genesis, cas: f.cas, blindHostMode: true })
    await blind.materialize([input])
    expect(blind.snapshot()).toEqual(full.snapshot())
    const forged = { ...full.exportMaterializedCache({ suffix: false }), executionState: { public: casRef('a'.repeat(64)) } }
    expect(await blind.restoreVerifiedFrontier(forged as unknown as Parameters<TopicKernel['restoreVerifiedFrontier']>[0])).toBe(false)
    expect(await blind.restoreVerifiedFrontier(blind.exportVerifiedFrontier())).toBe(true)
    expect(blind.topic('notes')).toBe(1)
  })
})
