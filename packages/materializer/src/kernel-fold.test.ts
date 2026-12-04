/**
 * Suffix folding (TopicKernelOptions.fold): a folding kernel and an unfolded one, fed the same
 * random arrival batches (late earlier ops included), agree on revision, state, execution roots,
 * every outcome and every event; folded outcomes stay readable (archive) and consensus-visible
 * (`ctx.opOutcome`); a serialized cache is checked against independently replayed original operations.
 */
import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { hydrateExecutionRead } from './execution-state.js'
import { decodeMaterializedCache, encodeMaterializedCache } from './materialized-cache.js'
import { CAS_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

const AUTHORS = [new Uint8Array(1952).fill(0xa1), new Uint8Array(1952).fill(0xb2)]
const LIMITS = { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 }
const FOLD = { high: 24, keep: 8 }

const REDUCER = `export default { reduce(s, tx, ctx) {
  if (tx.payload.reject) return { ok: false, code: 'refused' };
  const st = s || { n: 0 };
  const prior = typeof tx.payload.ref === 'string' ? ctx.opOutcome(tx.payload.ref) : null;
  return { ok: true, state: { n: st.n + tx.payload.d, prior }, events: [{ topic: 'x.added', payload: { d: tx.payload.d, prior } }] };
} };`

function genesisOf(module: string): LogGenesis {
  return {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:cas': CAS_BUILTIN_ID } }, imports: {}, topics: { x: { module } } },
    },
    limits: LIMITS,
    salt: new Uint8Array(16).fill(9),
  }
}

function makeOp(logId: Uint8Array, index: number, author: Uint8Array, operationId: string, ts: bigint, payload: Record<string, unknown>): KernelOperationInput {
  const nonce = new Uint8Array(16)
  new DataView(nonce.buffer).setUint32(0, index + 1)
  const core: OperationCore = {
    version: 1, logId, author, operationId, authorTimestampMs: ts, nonce, visibility: 'public',
    updates: [{ topic: 'x', input: payload as never }],
  }
  return { opId: operationIdDigest(core), core, verified: true }
}

/** Everything a reader can observe of a kernel. */
function observe(k: TopicKernel) {
  const rev = k.revision()
  return {
    digest: rev.digest, stateRoot: rev.stateRoot, orderLength: rev.orderLength, eventsFrom: rev.eventsFrom,
    topics: k.topics,
    executionState: k.executionState,
    outcomes: k.outcomes.map(o => ({ opId: o.opId, outcome: o.outcome, code: o.rejectionCode, events: o.events.map(e => [e.eventOrdinal, e.topic, e.payload]) })),
  }
}

describe('TopicKernel suffix folding', () => {
  const arrivalRuns: { folds: number; rewinds: number; restores: number }[] = []
  const checkpointRuns: { unfolds: number; restores: number; fullReplays: number; stored: number }[] = []
  it.each([1, 2, 3, 4])('matches an unfolded replica under random late arrivals, rewinds and cache restores (seed %i)', async seed => {
    let totalFolds = 0, totalRewinds = 0, totalRestores = 0
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    let a = seed * 7919
    const rand = (): number => { a = (a * 1103515245 + 12345) % 2147483648; return a / 2147483648 }
    const unfolded = new TopicKernel({ genesis, cas })
    const logId = unfolded.logId
    const ops: KernelOperationInput[] = []
    for (let i = 0; i < 180; i++) {
      const author = AUTHORS[rand() < 0.5 ? 0 : 1]!
      // ~10% reuse an earlier operation id (idempotency rejects the later one).
      const operationId = i > 4 && rand() < 0.1 ? `op-${Math.floor(rand() * i)}` : `op-${i}`
      const ref = ops.length > 0 ? bytesToHex(ops[Math.floor(rand() * ops.length)]!.opId) : null
      ops.push(makeOp(logId, i, author, operationId, BigInt(1_000 + Math.floor(rand() * 400)), { d: 1 + Math.floor(rand() * 5), ref, reject: rand() < 0.1 }))
    }
    // Mostly in timestamp order, with ~15% held back and delivered late.
    const sorted = [...ops].sort((x, y) => Number(x.core.authorTimestampMs - y.core.authorTimestampMs))
    const late = sorted.filter(() => rand() < 0.15)
    const arrival = [...sorted.filter(op => !late.includes(op)), ...late]

    let folded = new TopicKernel({ genesis, cas, fold: FOLD })
    const held: KernelOperationInput[] = []
    let sawArchive = false
    while (held.length < arrival.length) {
      held.push(...arrival.slice(held.length, held.length + 1 + Math.floor(rand() * 12)))
      await unfolded.materialize(held)
      try {
        await folded.materialize(held)
      } catch (error) {
        expect((error as Error).message).toBe('KERNEL_FRONTIER_REWIND')
        totalRewinds++
        folded.dispose()
        folded = new TopicKernel({ genesis, cas, fold: FOLD })
        await folded.materialize(held)
        // The full replay's long suffix folds on the next (here: idle) pass.
        await folded.materialize(held)
      }
      // A serialized restore performs full replay. Fold that locally verified execution on
      // an idle pass before checking the steady-state suffix bound.
      await folded.materialize(held)
      if (folded.archivedCount > 0) sawArchive = true
      expect(folded.materializedOutcomes.length).toBeLessThanOrEqual(FOLD.high + 48) // a late op inside the suffix caps one pass's fold at it
      expect(observe(folded)).toEqual(observe(unfolded))
      for (const op of held.slice(-6)) {
        const id = bytesToHex(op.opId)
        expect(folded.outcomeOf(id)).toEqual(unfolded.outcomeOf(id))
        expect(await hydrateExecutionRead(cas, () => folded.opOutcome(id))).toBe(await hydrateExecutionRead(cas, () => unfolded.opOutcome(id)))
      }
      if (rand() < 0.2 && folded.archivedCount > 0) {
        // Persist and reopen mid-stream: serialized state must match original-operation replay.
        await folded.commitMaterializedCache()
        const cache = folded.exportMaterializedCache()
        expect(cache.archivedCount).toBe(folded.archivedCount)
        expect(cache.outcomes.length).toBe(folded.materializedOutcomes.length)
        const reopened = new TopicKernel({ genesis, cas, fold: FOLD })
        expect(await reopened.restoreMaterializedCache(cache, [])).toBe(false)
        expect(await reopened.restoreMaterializedCache(cache, held)).toBe(true)
        expect(reopened.archivedCount).toBe(0)
        expect(reopened.materializedOutcomes).toHaveLength(held.length)
        expect(observe(reopened)).toEqual(observe(folded))
        folded.dispose()
        folded = reopened
        totalRestores++
      }
    }
    expect(sawArchive).toBe(true)
    totalFolds += folded.archivedCount > 0 ? 1 : 0
    // Time travel into folded history is refused (the session replays on an unfolded kernel).
    if (folded.archivedCount > 0) {
      await expect(folded.materializeAt({ opId: folded.outcomes[0]!.opId })).rejects.toThrow('TIME_TRAVEL_BEFORE_FRONTIER')
    }
    folded.dispose()
    unfolded.dispose()
    arrivalRuns.push({ folds: totalFolds, rewinds: totalRewinds, restores: totalRestores })
  }, 180_000)

  it('exercises folding, full rewinds and independently replayed cache candidates across the arrival seeds', () => {
    expect(arrivalRuns).toHaveLength(4)
    expect(arrivalRuns.reduce((n, run) => n + run.folds, 0)).toBeGreaterThan(0)
    expect(arrivalRuns.reduce((n, run) => n + run.rewinds, 0)).toBeGreaterThan(0)
    expect(arrivalRuns.reduce((n, run) => n + run.restores, 0)).toBeGreaterThan(0)
  })

  it.each([11, 12, 13])('rewinds a late op to the nearest fold checkpoint: identical to a full replay, bounded replays (seed %i)', async seed => {
    const CP = { ...FOLD, checkpoint: 32 }
    let unfolds = 0, restores = 0, fullReplays = 0
    resetPerfCounters()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    let a = seed * 104_729
    const rand = (): number => { a = (a * 1103515245 + 12345) % 2147483648; return a / 2147483648 }
    const logId = new TopicKernel({ genesis, cas }).logId
    const ops: KernelOperationInput[] = []
    const nextOp = (ts: bigint): KernelOperationInput => {
      const i = ops.length
      const author = AUTHORS[rand() < 0.5 ? 0 : 1]!
      const operationId = i > 4 && rand() < 0.1 ? `op-${Math.floor(rand() * i)}` : `op-${i}`
      const ref = i > 0 ? bytesToHex(ops[Math.floor(rand() * i)]!.opId) : null
      const op = makeOp(logId, i, author, operationId, ts, { d: 1 + Math.floor(rand() * 5), ref, reject: rand() < 0.1 })
      ops.push(op)
      return op
    }
    let kernel = new TopicKernel({ genesis, cas, fold: CP })
    const reference = new TopicKernel({ genesis, cas })
    const held: KernelOperationInput[] = []
    let clock = 10_000
    for (let step = 0; step < 40; step++) {
      // A run of in-order ops, then (most steps) one late op at a random depth into history.
      for (let j = 0; j < 4 + Math.floor(rand() * 8); j++) held.push(nextOp(BigInt(clock += 10)))
      let late: KernelOperationInput | null = null
      if (step > 3 && rand() < 0.7) {
        const sortedTs = held.map(op => Number(op.core.authorTimestampMs)).sort((x, y) => x - y)
        const at = sortedTs[Math.floor(rand() * sortedTs.length)]!
        late = nextOp(BigInt(at - 3))
        held.push(late)
      }
      let result: Awaited<ReturnType<TopicKernel['materialize']>>
      try {
        result = await kernel.materialize(held)
      } catch (error) {
        expect((error as Error).message).toBe('KERNEL_FRONTIER_REWIND')
        fullReplays++
        kernel.dispose()
        kernel = new TopicKernel({ genesis, cas, fold: CP })
        result = await kernel.materialize(held)
      }
      if (result.unfolded !== undefined) {
        unfolds++
        // Replayed: the ops from the checkpoint on, i.e. the ops sorting after the late op plus
        // at most one checkpoint interval and the unfolded suffix before it.
        const after = held.filter(op => late !== null && (op.core.authorTimestampMs > late.core.authorTimestampMs)).length
        expect(result.outcomes.length - (result.replayedFrom ?? 0)).toBeLessThanOrEqual(after + CP.checkpoint + CP.high + 16)
      }
      await reference.materialize(held)
      expect(observe(kernel)).toEqual(observe(reference))
      for (const op of held.slice(-4)) {
        const id = bytesToHex(op.opId)
        expect(await hydrateExecutionRead(cas, () => kernel.opOutcome(id))).toBe(await hydrateExecutionRead(cas, () => reference.opOutcome(id)))
      }
      if (rand() < 0.25 && kernel.archivedCount > 0) {
        // Persisted checkpoints are candidates; reopening independently replays the originals.
        await kernel.commitMaterializedCache()
        const cache = decodeMaterializedCache(encodeMaterializedCache(kernel.exportMaterializedCache()))!
        const reopened = new TopicKernel({ genesis, cas, fold: CP })
        expect(await reopened.restoreMaterializedCache(cache, [])).toBe(false)
        expect(await reopened.restoreMaterializedCache(cache, held)).toBe(true)
        expect(reopened.archivedCount).toBe(0)
        expect(reopened.materializedOutcomes).toHaveLength(held.length)
        expect(observe(reopened)).toEqual(observe(kernel))
        kernel.dispose()
        kernel = reopened
        restores++
      }
    }
    kernel.dispose()
    reference.dispose()
    checkpointRuns.push({ unfolds, restores, fullReplays, stored: perfCounters()['kernel.unfold.stored'] ?? 0 })
  }, 180_000)

  it('uses locally verified checkpoints for rewinds and replays serialized candidates across the checkpoint seeds', () => {
    expect(checkpointRuns).toHaveLength(3)
    const unfolds = checkpointRuns.reduce((n, run) => n + run.unfolds, 0)
    expect(unfolds).toBeGreaterThan(5)
    expect(checkpointRuns.reduce((n, run) => n + run.restores, 0)).toBeGreaterThan(0)
    // No serialized checkpoint is imported as authoritative execution state.
    expect(checkpointRuns.reduce((n, run) => n + run.stored, 0)).toBe(0)
    // Only a late op before the first checkpoint replays everything.
    expect(checkpointRuns.reduce((n, run) => n + run.fullReplays, 0)).toBeLessThan(unfolds)
  })

  it('a folded op leaving the eligible set rewinds to a checkpoint before it', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    const kernel = new TopicKernel({ genesis, cas, fold: { ...FOLD, checkpoint: 16 } })
    const ops = Array.from({ length: 80 }, (_, i) => makeOp(kernel.logId, i, AUTHORS[0]!, `op-${i}`, BigInt(1_000 + i), { d: 1, ref: null, reject: false }))
    for (let n = 10; n <= ops.length; n += 10) await kernel.materialize(ops.slice(0, n))
    expect(kernel.archivedCount).toBeGreaterThan(40)
    const without = ops.filter((_, i) => i !== 40)
    const result = await kernel.materialize(without)
    expect(result.unfolded?.length ?? 0).toBeGreaterThan(0)
    const reference = new TopicKernel({ genesis, cas })
    await reference.materialize(without)
    expect(observe(kernel)).toEqual(observe(reference))
  })

  it('a folded op leaving the eligible set forces a rewind', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    const kernel = new TopicKernel({ genesis, cas, fold: FOLD })
    const ops = Array.from({ length: 60 }, (_, i) => makeOp(kernel.logId, i, AUTHORS[0]!, `op-${i}`, BigInt(1_000 + i), { d: 1, ref: null, reject: false }))
    await kernel.materialize(ops)
    await kernel.materialize([...ops, makeOp(kernel.logId, 99, AUTHORS[0]!, 'op-99', 5_000n, { d: 1, ref: null, reject: false })])
    expect(kernel.archivedCount).toBeGreaterThan(0)
    await expect(kernel.materialize(ops.slice(1))).rejects.toThrow('KERNEL_FRONTIER_REWIND')
  })

  it('restores complete execution roots and rejects the same scoped handle after folding', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    const source = new TopicKernel({ genesis, cas, fold: { ...FOLD, checkpoint: 16 } })
    const ops = Array.from({ length: 60 }, (_, i) => makeOp(source.logId, i, AUTHORS[i % 2]!, `op-${i}`, BigInt(1_000 + i), { d: 1, ref: null, reject: false }))
    for (let n = 10; n <= ops.length; n += 10) await source.materialize(ops.slice(0, n))
    await source.commitMaterializedCache()
    const cache = decodeMaterializedCache(encodeMaterializedCache(source.exportMaterializedCache()))!
    expect(cache.executionState).toEqual(source.executionState)
    const coldCas = new ContentAddressedStore({ store })
    const reopened = new TopicKernel({ genesis, cas: coldCas, fold: FOLD })
    expect(await reopened.restoreMaterializedCache(cache, ops.slice(1))).toBe(false)
    expect(await reopened.restoreMaterializedCache(cache, ops)).toBe(true)
    const duplicate = makeOp(source.logId, 101, AUTHORS[0]!, 'op-0', 5_000n, { d: 100, ref: null, reject: false })
    await reopened.materialize([...ops, duplicate])
    expect(reopened.outcomeOf(bytesToHex(duplicate.opId))?.rejectionCode).toBe('operation_conflict')
    const reference = new TopicKernel({ genesis, cas })
    await reference.materialize([...ops, duplicate])
    expect(observe(reopened)).toEqual(observe(reference))
    source.dispose(); reopened.dispose(); reference.dispose()
  })
})
