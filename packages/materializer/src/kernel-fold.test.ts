/**
 * Suffix folding (TopicKernelOptions.fold): a folding kernel and an unfolded one, fed the same
 * random arrival batches (late earlier ops included), agree on revision, state, idempotency root,
 * every outcome and every event; folded outcomes stay readable (archive) and consensus-visible
 * (`ctx.opOutcome`); a cache with an archive restores exactly.
 */
import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { computeCasHash, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { decodeMaterializedCache, encodeMaterializedCache } from './materialized-cache.js'
import { CAS_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

const AUTHORS = [new Uint8Array(32).fill(0xa1), new Uint8Array(32).fill(0xb2)]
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
    seen: k.seenOpsRoot,
    outcomes: k.outcomes.map(o => ({ opId: o.opId, outcome: o.outcome, code: o.rejectionCode, events: o.events.map(e => [e.eventOrdinal, e.topic, e.payload]) })),
  }
}

describe('TopicKernel suffix folding', () => {
  it('matches an unfolded replica under random late arrivals, rewinds and cache restores', async () => {
    let totalFolds = 0, totalRewinds = 0, totalRestores = 0
    for (let seed = 1; seed <= 4; seed++) {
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
        if (folded.archivedCount > 0) sawArchive = true
        expect(folded.materializedOutcomes.length).toBeLessThanOrEqual(FOLD.high + 48) // a late op inside the suffix caps one pass's fold at it
        expect(observe(folded)).toEqual(observe(unfolded))
        for (const op of held.slice(-6)) {
          const id = bytesToHex(op.opId)
          expect(folded.outcomeOf(id)).toEqual(unfolded.outcomeOf(id))
          expect(folded.opOutcome(id)).toBe(unfolded.opOutcome(id))
        }
        if (rand() < 0.2 && folded.archivedCount > 0) {
          // Persist and reopen mid-stream: the archive restores from CAS pages.
          await folded.commitSeenOpsRoot()
          const cache = folded.exportMaterializedCache()
          expect(cache.archivedCount).toBe(folded.archivedCount)
          expect(cache.outcomes.length).toBe(folded.materializedOutcomes.length)
          const reopened = new TopicKernel({ genesis, cas, fold: FOLD })
          expect(await reopened.restoreMaterializedCache(cache, held)).toBe(true)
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
    }
    expect(totalFolds).toBeGreaterThan(0)
    expect(totalRewinds).toBeGreaterThan(0)
    expect(totalRestores).toBeGreaterThan(0)
  }, 180_000)

  it('rewinds a late op to the nearest fold checkpoint: identical to a full replay, bounded replays', async () => {
    const CP = { ...FOLD, checkpoint: 32 }
    let unfolds = 0, restores = 0, fullReplays = 0
    resetPerfCounters()
    for (let seed = 11; seed <= 13; seed++) {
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
        for (const op of held.slice(-4)) expect(kernel.opOutcome(bytesToHex(op.opId))).toBe(reference.opOutcome(bytesToHex(op.opId)))
        if (rand() < 0.25 && kernel.archivedCount > 0) {
          // Persist and reopen: checkpoints restore from CAS and load only when a rewind needs one.
          await kernel.commitSeenOpsRoot()
          const cache = decodeMaterializedCache(encodeMaterializedCache(kernel.exportMaterializedCache()))!
          const reopened = new TopicKernel({ genesis, cas, fold: CP })
          expect(await reopened.restoreMaterializedCache(cache, held)).toBe(true)
          expect(observe(reopened)).toEqual(observe(kernel))
          kernel.dispose()
          kernel = reopened
          restores++
        }
      }
      kernel.dispose()
      reference.dispose()
    }
    expect(unfolds).toBeGreaterThan(5)
    expect(restores).toBeGreaterThan(0)
    // Some rewinds went to a checkpoint restored from CAS (not held in memory).
    expect(perfCounters()['kernel.unfold.stored'] ?? 0).toBeGreaterThan(0)
    // Only a late op older than every kept checkpoint replays everything. Old checkpoints thin out
    // exponentially (O(log) kept), so such an op is deep in history (late ops land at uniformly
    // random depths here; without thinning 14 of 38 replayed everything).
    expect(fullReplays).toBeLessThan(2 * unfolds)
  }, 180_000)

  it('keeps O(log) rollback snapshots and fold checkpoints over a long history; late ops still replay exactly', async () => {
    // Every state names a distinct 64-hex value (a CAS-hash-shaped string), so the CAS roots a
    // kernel retains (gcRoots, archiveRoots) count the distinct states its snapshots pin.
    const COUNTER = `export default { reduce(s) {
      const n = ((s && s.n) || 0) + 1;
      return { ok: true, state: { n, h: n.toString(16).padStart(64, '0') } };
    } };`
    const pinned = (roots: Iterable<string>): number => [...roots].filter(r => r.startsWith('0000000000')).length
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(COUNTER), [], 'public')}`
    const genesis = genesisOf(module)
    const logId = new TopicKernel({ genesis, cas }).logId
    let a = 4242
    const rand = (): number => { a = (a * 1103515245 + 12345) % 2147483648; return a / 2147483648 }
    const ops = Array.from({ length: 3000 }, (_, i) => makeOp(logId, i, AUTHORS[i % 2]!, `op-${i}`, BigInt(10_000 + i * 10), {}))
    const unfolded = new TopicKernel({ genesis, cas })
    const folding = new TopicKernel({ genesis, cas, fold: { high: 256, keep: 64, checkpoint: 64 } })
    for (let n = 30; n <= ops.length; n += 30) {
      await unfolded.materialize(ops.slice(0, n))
      await folding.materialize(ops.slice(0, n))
    }
    // Without folding the suffix is all 3,000 ops: 187 snapshots at one per 16 ops before thinning.
    expect(pinned(unfolded.gcRoots())).toBeLessThanOrEqual(40)
    expect(folding.archivedCount).toBeGreaterThan(2_500)
    await folding.commitSeenOpsRoot()
    // 45 checkpoints (one per 64 folded ops) before thinning.
    expect(folding.exportMaterializedCache().checkpoints?.length ?? 0).toBeLessThanOrEqual(2 * Math.log2(3000 / 64) + 4)
    expect(pinned([...folding.gcRoots(), ...folding.archiveRoots()])).toBeLessThanOrEqual(40)

    // Late ops at random depths rewind to a kept snapshot or checkpoint (or replay everything):
    // identical to a fresh full replay.
    const held = [...ops]
    let k = folding
    for (let i = 0; i < 12; i++) {
      held.push(makeOp(logId, 5_000 + i, AUTHORS[1]!, `late-${i}`, BigInt(10_000 + Math.floor(rand() * 3000) * 10 + 5), {}))
      await unfolded.materialize(held)
      try {
        await k.materialize(held)
      } catch (error) {
        expect((error as Error).message).toBe('KERNEL_FRONTIER_REWIND')
        k.dispose()
        k = new TopicKernel({ genesis, cas, fold: { high: 256, keep: 64, checkpoint: 64 } })
        await k.materialize(held)
      }
      const reference = new TopicKernel({ genesis, cas })
      await reference.materialize(held)
      expect(observe(unfolded)).toEqual(observe(reference))
      expect(observe(k)).toEqual(observe(reference))
      reference.dispose()
    }
    k.dispose()
    unfolded.dispose()
  }, 180_000)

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

  it('a small idempotency set commits its empty buckets as one node, with an unchanged root', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    const kernel = new TopicKernel({ genesis, cas })
    const ops = Array.from({ length: 10 }, (_, i) => makeOp(kernel.logId, i, AUTHORS[i % 2]!, `op-${i}`, BigInt(1_000 + i), { d: 1, ref: null, reject: false }))
    await kernel.materialize(ops)
    resetPerfCounters()
    const root = await kernel.commitSeenOpsRoot()
    // A fresh set dirties all 256 buckets; at most 10 hold keys. Per-bucket work would be > 512 encodes.
    expect(perfCounters()['cbor.encode'] ?? 0).toBeLessThan(64)
    expect(perfCounters()['sha256Sync'] ?? 0).toBeLessThan(64)
    // The root is the paged form over every bucket: [tag, 256 bucket node hashes].
    const buckets: string[][] = Array.from({ length: 256 }, () => [])
    for (const op of ops) {
      const key = `public:${bytesToHex(op.core.author)}:${op.core.operationId}`
      let h = 0x811c9dc5
      for (let i = 0; i < key.length; i++) { h ^= key.charCodeAt(i); h = Math.imul(h, 0x01000193) }
      buckets[(h >>> 0) % 256]!.push(key)
    }
    const hashes = buckets.map(keys => computeCasHash(encodeCanonicalCbor(keys.sort()), []))
    expect(root).toBe(computeCasHash(encodeCanonicalCbor(['chronolog-seen/v2', hashes]), hashes))
    expect(kernel.seenOpsRoot).toBe(root)
    // Every linked bucket node is durable, so a reopened kernel restores from the root.
    for (const hash of new Set(hashes)) expect(await cas.get(hash, 'any')).not.toBeNull()
    const reopened = new TopicKernel({ genesis, cas })
    expect(await reopened.restoreMaterializedCache(kernel.exportMaterializedCache(), ops)).toBe(true)
    expect(reopened.seenOpsRoot).toBe(root)
  })

  it('restores a cache whose idempotency root is a single sorted node (older caches)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis = genesisOf(module)
    const source = new TopicKernel({ genesis, cas })
    const ops = Array.from({ length: 10 }, (_, i) => makeOp(source.logId, i, AUTHORS[i % 2]!, `op-${i}`, BigInt(1_000 + i), { d: 1, ref: null, reject: false }))
    await source.materialize(ops)
    const paged = await source.commitSeenOpsRoot()
    const keys = ops.map(op => `public:${bytesToHex(op.core.author)}:${op.core.operationId}`).sort()
    const legacy = await cas.put(encodeCanonicalCbor(keys), [], 'private')
    const reopened = new TopicKernel({ genesis, cas })
    expect(await reopened.restoreMaterializedCache({ ...source.exportMaterializedCache(), seenOpsRoot: legacy }, ops)).toBe(true)
    expect(reopened.revision().digest).toBe(source.revision().digest)
    // The root is recomputed in the paged form: identical to a replica that never held the old one.
    expect(reopened.seenOpsRoot).toBe(paged)
  })
})
