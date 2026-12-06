import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  decodeOperationCore,
  encodeOperationCore,
  operationIdDigest,
} from '@chronolog/protocol'
import {
  decodeMaterializedCache,
  encodeMaterializedCache,
  seedStandardModules,
  TopicKernel,
  type KernelOperationInput,
  type KernelSettlementBatch,
} from '@chronolog/materializer'
import { createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

const LOG_LIST_REDUCER = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state) ? state : [];
    return { ok: true, state: [...items, { id: tx.payload.id, tag: tx.payload.tag ?? null }] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};
`.trim()

const ADVERSARIAL_ORDER_KEY_INTERPRETER = `
export const lamportChaos = {
  orderKey(fact) {
    const inp = fact.updates && fact.updates[0] && fact.updates[0].input;
    if (!inp || typeof inp !== 'object') return [0, fact.author];
    if (inp.poison === 'omit') return null;
    if (inp.poison === 'throw') throw new Error('POISON_ORDER_KEY');
    if (inp.poison === 'badType') return { not: 'an-array' };
    if (inp.poison === 'fuel') { let x = 0; while (true) x++; }
    const clock = Number.isSafeInteger(inp.clock) ? inp.clock : 0;
    return [clock, fact.author];
  },
};
export const primaryTsChaos = {
  orderKey(fact) {
    const inp = fact.updates && fact.updates[0] && fact.updates[0].input;
    if (!inp || typeof inp !== 'object') return [0, fact.author];
    if (inp.poison === 'omit') return null;
    if (inp.poison === 'throw') throw new Error('POISON_ORDER_KEY');
    if (inp.poison === 'badType') return 'not-a-tuple';
    if (inp.poison === 'fuel') { let x = 0; while (true) x++; }
    const prio = Number.isSafeInteger(inp.prio) ? inp.prio : 0;
    return [-prio, fact.author];
  },
};
`.trim()

const FEE_BATCH_CHAOS_INTERPRETER = `
export const feeBatchChaos = {
  orderBatch(facts) {
    const feeOf = f => {
      const inp = f.updates && f.updates[0] && f.updates[0].input;
      return inp && typeof inp === 'object' && Number.isSafeInteger(inp.fee) ? inp.fee : 0;
    };
    return facts
      .filter(f => {
        const inp = f.updates && f.updates[0] && f.updates[0].input;
        return !(inp && typeof inp === 'object' && inp.omit === true);
      })
      .slice()
      .sort((a, b) => {
        const fa = feeOf(a), fb = feeOf(b);
        if (fa !== fb) return fb - fa;
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      })
      .map(f => f.id);
  },
};
`.trim()

let opSeq = 1
function makeOp(
  logId: Uint8Array,
  author: Uint8Array,
  authorTimestampMs: bigint,
  topic: string,
  input: Record<string, unknown>,
): KernelOperationInput {
  const nonce = new Uint8Array(16)
  new DataView(nonce.buffer).setUint32(12, opSeq)
  const coreBytes = encodeOperationCore({
    version: 1,
    logId,
    operationId: `chaos-op-${opSeq++}`,
    author,
    authorTimestampMs,
    nonce,
    visibility: 'public',
    updates: [{ topic, input: input as never }],
  })
  return {
    opId: operationIdDigest(coreBytes),
    core: decodeOperationCore(coreBytes),
    verified: true,
  }
}

async function seedGenesisCas(casNodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[]): Promise<ContentAddressedStore> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await seedStandardModules(cas)
  if (casNodes.length > 0) {
    await cas.putManyVerified(casNodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
  }
  return cas
}

describe('fast-path interpreter chaos (order-key & append-only)', () => {
  it('converges order-key (Lamport and primary:authorTimestampMs) under random arrival shuffles, poison facts, suffix folding, GC, and cache restore', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const authorBytes = hexToBytes(device.identity.publicKey)
    try {
      for (const variant of ['lamport', 'primaryTs'] as const) {
        const genesis = await createLogGenesis({
          privateLog: false,
          executionEnvironment: 'on-log',
          creator: { publicKey: device.identity.publicKey, administrator: true, writer: true, reader: true },
          interpretation: variant === 'lamport'
            ? { module: 'app/interp', export: 'lamportChaos', mode: 'order-key' }
            : { module: 'app/interp', export: 'primaryTsChaos', mode: 'order-key', primary: 'authorTimestampMs' },
          imports: { 'app/interp': ADVERSARIAL_ORDER_KEY_INTERPRETER, 'app/list': LOG_LIST_REDUCER },
          topics: { items: { module: 'app/list' } },
          limits: { maxFuel: 15_000 },
        })
        const logId = hexToBytes(genesis.logId)

        await fc.assert(
          fc.asyncProperty(
            fc.array(
              fc.record({
                ts: fc.integer({ min: 1, max: 12 }),
                clock: fc.integer({ min: 1, max: 6 }),
                prio: fc.integer({ min: -5, max: 5 }),
                poison: fc.constantFrom('none', 'none', 'none', 'none', 'none', 'omit', 'throw', 'badType'),
              }),
              { minLength: 8, maxLength: 12 },
            ),
            fc.integer({ min: 1, max: 0x7fffffff }),
            async (specs, shuffleSeed) => {
              const ops: KernelOperationInput[] = []
              for (let i = 0; i < specs.length; i++) {
                const s = specs[i]!
                ops.push(makeOp(
                  logId,
                  authorBytes,
                  BigInt(s.ts * 10 + i),
                  'items',
                  {
                    id: `op-${i}`,
                    clock: s.clock,
                    prio: s.prio,
                    ...(s.poison === 'none' ? {} : { poison: s.poison }),
                  },
                ))
              }

              // Deterministically shuffle arrival order.
              const shuffled = ops.slice()
              let state = shuffleSeed >>> 0
              for (let i = shuffled.length - 1; i > 0; i--) {
                state = (Math.imul(state, 1664525) + 1013904223) >>> 0
                const j = state % (i + 1)
                ;[shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!]
              }

              // Reference cold kernel (no folding, receives all ops at once).
              const refCas = await seedGenesisCas(genesis.casNodes)
              const ref = new TopicKernel({ genesis: genesis.genesis, cas: refCas })
              // Folding incremental kernel receiving ops in small shuffled chunks.
              const foldCas = await seedGenesisCas(genesis.casNodes)
              let folded = new TopicKernel({
                genesis: genesis.genesis,
                cas: foldCas,
                snapshotInterval: 2,
                fold: { high: 6, keep: 2, checkpoint: 2 },
              })

              try {
                const refRes = await ref.materialize(ops)
                expect(refRes.pendingDependencies).toEqual([])
                expect(refRes.stuck).toBeUndefined()

                const held: KernelOperationInput[] = []
                for (let idx = 0; idx < shuffled.length; idx += 3) {
                  for (const op of shuffled.slice(idx, idx + 3)) held.push(op)
                  try {
                    await folded.materialize(held)
                  } catch (err) {
                    if (err instanceof Error && err.message === 'KERNEL_FRONTIER_REWIND') {
                      folded.dispose()
                      folded = new TopicKernel({
                        genesis: genesis.genesis,
                        cas: foldCas,
                        snapshotInterval: 2,
                        fold: { high: 6, keep: 2, checkpoint: 2 },
                      })
                      await folded.materialize(held)
                    } else {
                      throw err
                    }
                  }
                }

                // Exact state & digest parity with cold reference despite suffix folding + late earlier-key arrivals!
                expect(folded.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
                expect(folded.historyDigest).toBe(ref.historyDigest)
                expect(await folded.query('items', null)).toEqual(await ref.query('items', null))

                // Commit cache, run CAS GC, and verify cache restore matches cold replay!
                await folded.commitMaterializedCache()
                await foldCas.collectGarbage([...folded.gcRoots(), ...genesis.casNodes.map(n => n.hash)])
                const encoded = encodeMaterializedCache(folded.exportMaterializedCache())
                const decoded = decodeMaterializedCache(encoded)
                expect(decoded).not.toBeNull()
                const warm = new TopicKernel({ genesis: genesis.genesis, cas: foldCas })
                try {
                  expect(await warm.restoreMaterializedCache(decoded!, held)).toBe(true)
                  expect(warm.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
                  expect(warm.historyDigest).toBe(ref.historyDigest)
                } finally {
                  warm.dispose()
                }
              } finally {
                ref.dispose()
                folded.dispose()
              }
            },
          ),
          { numRuns: 6, seed: variant === 'lamport' ? 0x1A3901 : 0x1A3902 },
        )
      }
    } finally {
      await device.close()
    }
  })

  it('unfolds order-key suffix fold when a late op has a smaller custom orderKey despite a larger raw authorTimestampMs', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const authorBytes = hexToBytes(device.identity.publicKey)
    try {
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, administrator: true, writer: true, reader: true },
        interpretation: { module: 'app/interp', export: 'lamportChaos', mode: 'order-key' },
        imports: { 'app/interp': ADVERSARIAL_ORDER_KEY_INTERPRETER, 'app/list': LOG_LIST_REDUCER },
        topics: { items: { module: 'app/list' } },
      })
      const logId = hexToBytes(genesis.logId)
      const initialOps = Array.from({ length: 8 }, (_, i) =>
        makeOp(logId, authorBytes, BigInt((i + 1) * 10), 'items', { id: `init-${i}`, clock: (i + 1) * 10 }),
      )
      const triggerFold = makeOp(logId, authorBytes, 90n, 'items', { id: 'trigger', clock: 90 })
      // Larger authorTimestampMs (100 > 60), but SMALLER Lamport clock (5 < 10) -> MUST sort first!
      const lateEarlierKey = makeOp(logId, authorBytes, 100n, 'items', { id: 'late-first', clock: 5 })
      const allOps = [...initialOps, triggerFold, lateEarlierKey]

      const refCas = await seedGenesisCas(genesis.casNodes)
      const ref = new TopicKernel({ genesis: genesis.genesis, cas: refCas })
      const foldCas = await seedGenesisCas(genesis.casNodes)
      let folded = new TopicKernel({
        genesis: genesis.genesis,
        cas: foldCas,
        snapshotInterval: 2,
        fold: { high: 6, keep: 2, checkpoint: 2 },
      })
      try {
        await ref.materialize(allOps)
        await folded.materialize(initialOps)
        const foldPass = await folded.materialize([...initialOps, triggerFold])
        expect(foldPass.folded).toBeGreaterThan(0)
        try {
          await folded.materialize(allOps)
        } catch (err) {
          if (err instanceof Error && err.message === 'KERNEL_FRONTIER_REWIND') {
            folded.dispose()
            folded = new TopicKernel({ genesis: genesis.genesis, cas: foldCas })
            await folded.materialize(allOps)
          } else {
            throw err
          }
        }
        expect(await folded.query('items', null)).toEqual(await ref.query('items', null))
        expect(folded.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
        expect(folded.historyDigest).toBe(ref.historyDigest)
      } finally {
        ref.dispose()
        folded.dispose()
      }
    } finally {
      await device.close()
    }
  })

  it('keeps append-only settled prefix monotonic under missing batch members, out-of-order heights, custom orderBatch, and warm cache restore', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const authorBytes = hexToBytes(device.identity.publicKey)
    try {
      for (const custom of [false, true] as const) {
        const genesis = await createLogGenesis({
          privateLog: false,
          executionEnvironment: 'on-log',
          creator: { publicKey: device.identity.publicKey, administrator: true, writer: true, reader: true },
          interpretation: custom
            ? { module: 'app/batch', export: 'feeBatchChaos', mode: 'append-only' }
            : { module: 'chronolog/interpretation', export: 'settlementOrder', mode: 'append-only' },
          imports: custom
            ? { 'app/batch': FEE_BATCH_CHAOS_INTERPRETER, 'app/list': LOG_LIST_REDUCER }
            : { 'app/list': LOG_LIST_REDUCER },
          topics: { items: { module: 'app/list' } },
        })
        const logId = hexToBytes(genesis.logId)

        await fc.assert(
          fc.asyncProperty(
            fc.array(
              fc.record({
                ts: fc.integer({ min: 1, max: 30 }),
                fee: fc.integer({ min: 0, max: 20 }),
                omit: fc.boolean(),
              }),
              { minLength: 8, maxLength: 10 },
            ),
            async (specs) => {
              const ops: KernelOperationInput[] = []
              for (let i = 0; i < specs.length; i++) {
                const s = specs[i]!
                ops.push(makeOp(
                  logId,
                  authorBytes,
                  BigInt(s.ts * 10 + i),
                  'items',
                  { id: `b-${i}`, fee: s.fee, ...(custom && s.omit ? { omit: true } : {}) },
                ))
              }
              const hexIds = ops.map(o => bytesToHex(o.opId))

              // Build 3 settled batches whose order deliberately disagrees with raw chronological order!
              const b1: KernelSettlementBatch = { height: 1, opIds: [hexIds[4]!, hexIds[1]!, hexIds[2]!] }
              const b2: KernelSettlementBatch = { height: 2, opIds: [hexIds[5]!, hexIds[0]!] }
              const b3: KernelSettlementBatch = { height: 3, opIds: [hexIds[6]!, hexIds[3]!] }
              const allBatches: readonly KernelSettlementBatch[] = [b1, b2, b3]

              const refCas = await seedGenesisCas(genesis.casNodes)
              const ref = new TopicKernel({ genesis: genesis.genesis, cas: refCas })
              const liveCas = await seedGenesisCas(genesis.casNodes)
              const live = new TopicKernel({ genesis: genesis.genesis, cas: liveCas })

              try {
                const refRes = await ref.materialize(ops, { settlementBatches: allBatches })
                expect(refRes.pendingDependencies).toEqual([])

                // Step 1: Deliver height 2 BEFORE height 1, and withhold op[4] (a member of height 1)!
                const partialOps = ops.filter((_, idx) => idx !== 4)
                const step1 = await live.materialize(partialOps, { settlementBatches: [b2, b1] })
                // Missing batch member op[4] must stall height 1 as a pending dependency (never skip & advance!).
                expect(step1.pendingDependencies.some(d => d.includes(hexIds[4]!))).toBe(true)

                // Step 2: Missing op[4] arrives along with height 3 -> all 3 heights settle cleanly in canonical order!
                const step2 = await live.materialize(ops, { settlementBatches: [b3, b1, b2] })
                expect(step2.pendingDependencies).toEqual([])
                expect(live.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
                expect(live.historyDigest).toBe(ref.historyDigest)
                const liveItems = await live.query('items', null) as Array<{ id: string }>
                expect(liveItems).toEqual(await ref.query('items', null))
                // Omitted facts in custom orderBatch MUST NOT leak into the unsettled chronological tail!
                if (custom) {
                  const settledIds = new Set([...b1.opIds, ...b2.opIds, ...b3.opIds])
                  for (let i = 0; i < specs.length; i++) {
                    if (specs[i]!.omit && settledIds.has(hexIds[i]!)) {
                      expect(liveItems.some(item => item.id === `b-${i}`)).toBe(false)
                    }
                  }
                }

                // Step 3: Warm cache export + restore with settlementBatches must hit cache and match cold replica!
                await live.commitMaterializedCache()
                const cache = decodeMaterializedCache(encodeMaterializedCache(live.exportMaterializedCache()))
                expect(cache).not.toBeNull()
                const warm = new TopicKernel({ genesis: genesis.genesis, cas: liveCas })
                try {
                  expect(await warm.restoreMaterializedCache(cache!, ops, { settlementBatches: allBatches })).toBe(true)
                  expect(warm.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
                  expect(warm.historyDigest).toBe(ref.historyDigest)
                } finally {
                  warm.dispose()
                }
              } finally {
                ref.dispose()
                live.dispose()
              }
            },
          ),
          { numRuns: 5, seed: custom ? 0xA99E02 : 0xA99E01 },
        )
      }
    } finally {
      await device.close()
    }
  })

  it('folds strictly settled prefix heights in append-only mode with zero settled rewinds, GC, and warm restore', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const authorBytes = hexToBytes(device.identity.publicKey)
    try {
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, administrator: true, writer: true, reader: true },
        interpretation: { module: 'app/batch', export: 'feeBatchChaos', mode: 'append-only' },
        imports: { 'app/batch': FEE_BATCH_CHAOS_INTERPRETER, 'app/list': LOG_LIST_REDUCER },
        topics: { items: { module: 'app/list' } },
      })
      const logId = hexToBytes(genesis.logId)
      // 12 ops across 6 settled heights + 2 unsettled tail ops (one with an EARLIER raw timestamp!).
      const ops = Array.from({ length: 14 }, (_, i) =>
        makeOp(logId, authorBytes, BigInt(i === 13 ? 1 : (i + 1) * 10), 'items', { id: `ao-${i}`, fee: 20 - i }),
      )
      const ids = ops.map(o => bytesToHex(o.opId))
      const batches: KernelSettlementBatch[] = [
        { partition: 'log', height: 1, opIds: [ids[0]!, ids[1]!] },
        { partition: 'log', height: 2, opIds: [ids[2]!, ids[3]!] },
        { partition: 'log', height: 3, opIds: [ids[4]!, ids[5]!] },
        { partition: 'log', height: 4, opIds: [ids[6]!, ids[7]!] },
        { partition: 'log', height: 5, opIds: [ids[8]!, ids[9]!] },
        { partition: 'log', height: 6, opIds: [ids[10]!, ids[11]!] },
      ]

      const refCas = await seedGenesisCas(genesis.casNodes)
      const ref = new TopicKernel({ genesis: genesis.genesis, cas: refCas })
      const foldCas = await seedGenesisCas(genesis.casNodes)
      const folded = new TopicKernel({
        genesis: genesis.genesis,
        cas: foldCas,
        snapshotInterval: 2,
        fold: { high: 6, keep: 2, checkpoint: 2 },
      })
      try {
        await ref.materialize(ops, { settlementBatches: batches })

        // Feed heights 1..4 (8 ops > fold.high=6), then height 5 triggers settled prefix folding!
        await folded.materialize(ops.slice(0, 8), { settlementBatches: batches.slice(0, 4) })
        const foldPass = await folded.materialize(ops.slice(0, 10), { settlementBatches: batches.slice(0, 5) })
        expect(foldPass.folded).toBeGreaterThan(0)
        // Now feed height 6 PLUS unsettled tail ops including ops[13] with timestamp=1 (earlier than all folded ops!).
        // Must NEVER rewind the folded settled prefix and must match the cold unfolded replica identically!
        const tailPass = await folded.materialize(ops, { settlementBatches: batches })
        expect(tailPass.pendingDependencies).toEqual([])
        expect(folded.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
        expect(folded.historyDigest).toBe(ref.historyDigest)
        expect(await folded.query('items', null)).toEqual(await ref.query('items', null))

        // Commit, GC, and warm restore from folded append-only cache.
        await folded.commitMaterializedCache()
        await foldCas.collectGarbage([...folded.gcRoots(), ...genesis.casNodes.map(n => n.hash)])
        const cache = decodeMaterializedCache(encodeMaterializedCache(folded.exportMaterializedCache()))
        expect(cache).not.toBeNull()
        expect(cache!.frontierOpIds.length).toBeGreaterThan(0)
        const warm = new TopicKernel({ genesis: genesis.genesis, cas: foldCas })
        try {
          expect(await warm.restoreMaterializedCache(cache!, ops, { settlementBatches: batches })).toBe(true)
          expect(warm.revision('local').stateRoot).toBe(ref.revision('local').stateRoot)
          expect(warm.historyDigest).toBe(ref.historyDigest)
        } finally {
          warm.dispose()
        }

        // If a brand-new 2nd partition activates at height 1 (<= maxFoldedHeight), strategy requests clean rewind.
        const secondPartOp = makeOp(logId, authorBytes, 500n, 'items', { id: 'p2-h1', fee: 99 })
        const secondBatch: KernelSettlementBatch = { partition: 'topics:extra', height: 1, opIds: [bytesToHex(secondPartOp.opId)] }
        await expect(
          folded.materialize([...ops, secondPartOp], { settlementBatches: [...batches, secondBatch] }),
        ).rejects.toThrow('KERNEL_FRONTIER_REWIND')
      } finally {
        ref.dispose()
        folded.dispose()
      }
    } finally {
      await device.close()
    }
  })
})
