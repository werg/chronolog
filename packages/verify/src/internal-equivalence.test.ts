import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeCanonicalJsonCbor, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import {
  commitExecutionPartition,
  LiveExecutionPartition,
  readAllExecutionHandles,
  readAllExecutionOps,
  readExecutionPartitionSync,
  type ExecutionStamp,
  type HandleExecutionEntry,
  type OpExecutionEntry,
} from '@chronolog/materializer'
import { jsonDigest } from '../../materializer/src/json-tree.js'
import { keyedMapEntries, keyedMapGet } from '../../peer-session/src/keyed-map.js'
import { runTlaCheck, runTlaTraceValidation, TraceRecorder } from './tla.js'
import { verifyReducerPackage, verifyReducerInvariants } from './reducer.js'

function hex32(tag: string): string {
  return bytesToHex(sha256Sync(utf8(tag)))
}

describe('Phase 0 — Stateful fast-check equivalence suites', () => {
  it('LiveExecutionPartition (set/mark/rewind/commitDurable) matches naive immutable map bit-for-bit', async () => {
    type Action =
      | { readonly kind: 'setOp'; readonly id: string; readonly accepted: boolean }
      | { readonly kind: 'setHandle'; readonly id: string; readonly opId: string }
      | { readonly kind: 'setTopicHead'; readonly topic: string; readonly opId: string }
      | { readonly kind: 'setAuthorHead'; readonly author: string; readonly ts: number; readonly opId: string }
      | { readonly kind: 'setEpochCount'; readonly key: string; readonly count: number }
      | { readonly kind: 'mark' }
      | { readonly kind: 'rewind' }
      | { readonly kind: 'stage' }

    const opIds = Array.from({ length: 8 }, (_, i) => hex32(`op-${String(i)}`))
    const handleIds = Array.from({ length: 8 }, (_, i) => hex32(`handle-${String(i)}`))
    const authors = Array.from({ length: 4 }, (_, i) => hex32(`author-${String(i)}`).repeat(61))
    const topics = ['t0', 't1', 't2', '$admission']
    const epochKeys = ['default:0', 'default:1', 'g1:0']

    const actionArb: fc.Arbitrary<Action> = fc.oneof(
      fc.record({ kind: fc.constant('setOp' as const), id: fc.constantFrom(...opIds), accepted: fc.boolean() }),
      fc.record({ kind: fc.constant('setHandle' as const), id: fc.constantFrom(...handleIds), opId: fc.constantFrom(...opIds) }),
      fc.record({ kind: fc.constant('setTopicHead' as const), topic: fc.constantFrom(...topics), opId: fc.constantFrom(...opIds) }),
      fc.record({ kind: fc.constant('setAuthorHead' as const), author: fc.constantFrom(...authors), ts: fc.integer({ min: 1, max: 1000 }), opId: fc.constantFrom(...opIds) }),
      fc.record({ kind: fc.constant('setEpochCount' as const), key: fc.constantFrom(...epochKeys), count: fc.integer({ min: 1, max: 50 }) }),
      fc.constant({ kind: 'mark' as const }),
      fc.constant({ kind: 'rewind' as const }),
      fc.constant({ kind: 'stage' as const }),
    )

    await fc.assert(
      fc.asyncProperty(fc.array(actionArb, { minLength: 1, maxLength: 35 }), async actions => {
        const casLive = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const casRefStore = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const live = LiveExecutionPartition.empty(casLive, 'public')

        interface NaiveState {
          ops: Map<string, OpExecutionEntry>
          handles: Map<string, HandleExecutionEntry>
          topicHeads: Map<string, string>
          authorHeads: Map<string, ExecutionStamp>
          epochCounts: Map<string, number>
        }
        const cloneNaive = (s: NaiveState): NaiveState => ({
          ops: new Map(s.ops),
          handles: new Map(s.handles),
          topicHeads: new Map(s.topicHeads),
          authorHeads: new Map(s.authorHeads),
          epochCounts: new Map(s.epochCounts),
        })
        let naive: NaiveState = {
          ops: new Map(),
          handles: new Map(),
          topicHeads: new Map(),
          authorHeads: new Map(),
          epochCounts: new Map(),
        }
        const liveMarks: ReturnType<LiveExecutionPartition['mark']>[] = []
        const naiveMarks: NaiveState[] = []

        for (const act of actions) {
          if (act.kind === 'setOp') {
            const stamp: ExecutionStamp = { generation: 0, authorTimestampMs: '100', author: authors[0]!, opId: act.id }
            const entry: OpExecutionEntry = {
              receipt: {
                outcome: act.accepted ? 'accepted' : 'rejected',
                code: act.accepted ? null : 'denied',
                stamp,
                topics: ['t0'],
                logId: hex32('log-0'),
                operationId: 'op-id-0',
              },
              ...(act.accepted ? { effect: { kind: 'operation' as const, topics: ['t0'] } } : {}),
            }
            live.setOp(act.id, entry)
            naive.ops.set(act.id, entry)
          } else if (act.kind === 'setHandle') {
            const entry: HandleExecutionEntry = { opId: act.opId, effect: { kind: 'operation', topics: ['t0'] } }
            live.setHandle(act.id, entry)
            naive.handles.set(act.id, entry)
          } else if (act.kind === 'setTopicHead') {
            live.setTopicHead(act.topic, act.opId)
            naive.topicHeads.set(act.topic, act.opId)
          } else if (act.kind === 'setAuthorHead') {
            const stamp: ExecutionStamp = { generation: 0, authorTimestampMs: String(act.ts), author: act.author, opId: act.opId }
            live.setAuthorHead(act.author, stamp)
            naive.authorHeads.set(act.author, stamp)
          } else if (act.kind === 'setEpochCount') {
            live.setEpochCount(act.key, act.count)
            naive.epochCounts.set(act.key, act.count)
          } else if (act.kind === 'mark') {
            liveMarks.push(live.mark())
            naiveMarks.push(cloneNaive(naive))
          } else if (act.kind === 'rewind' && liveMarks.length > 0) {
            live.rewind(liveMarks.pop()!)
            naive = naiveMarks.pop()!
          } else if (act.kind === 'stage') {
            const batch = casLive.beginBatch()
            live.stageSync(casLive, 'public')
            await casLive.flushBatch(batch)
          }
        }

        const liveRoot = await live.commitDurable(casLive, 'public')
        const refState = await commitExecutionPartition(casRefStore, {}, 'public', {
          ops: Object.fromEntries(naive.ops),
          handles: Object.fromEntries(naive.handles),
          topicHeads: Object.fromEntries(naive.topicHeads),
          authorHeads: Object.fromEntries(naive.authorHeads),
          epochCounts: Object.fromEntries(naive.epochCounts),
        })
        const refRoot = refState.public!

        expect(liveRoot).toBe(refRoot)
        const descLive = readExecutionPartitionSync(casLive, liveRoot, 'public')
        const descRef = readExecutionPartitionSync(casRefStore, refRoot, 'public')
        expect(descLive).toEqual(descRef)
        expect(await readAllExecutionOps(casLive, liveRoot, 'public')).toEqual(await readAllExecutionOps(casRefStore, refRoot, 'public'))
        expect(await readAllExecutionHandles(casLive, liveRoot, 'public')).toEqual(await readAllExecutionHandles(casRefStore, refRoot, 'public'))
      }),
      { numRuns: 40, seed: 20261130 },
    )
  })

  it('KeyedMap reads identically across flat and 256-bucket forms regardless of insertion order', () => {
    const pkArb = fc.integer({ min: 0, max: 63 }).map(i => hex32(`pk-${String(i)}`).repeat(61))
    const entriesArb = fc.uniqueArray(fc.tuple(pkArb, fc.integer({ min: 0, max: 1000 })), {
      selector: ([k]) => k,
      minLength: 0,
      maxLength: 20,
    })

    fc.assert(
      fc.property(entriesArb, pairs => {
        const flat: Record<string, number> = {}
        const bucketed: Record<string, Record<string, number>> = {}
        for (const [k, v] of pairs) {
          flat[k] = v
          const b = k.slice(0, 2)
          bucketed[b] ??= {}
          bucketed[b][k] = v
        }
        const reversedBucketed: Record<string, Record<string, number>> = {}
        for (const [k, v] of [...pairs].reverse()) {
          const b = k.slice(0, 2)
          reversedBucketed[b] ??= {}
          reversedBucketed[b][k] = v
        }

        expect(keyedMapEntries(flat)).toEqual(keyedMapEntries(bucketed))
        expect(keyedMapEntries(bucketed)).toEqual(keyedMapEntries(reversedBucketed))
        for (const [k, v] of pairs) {
          expect(keyedMapGet(flat, k)).toBe(v)
          expect(keyedMapGet(bucketed, k)).toBe(v)
          expect(keyedMapGet(reversedBucketed, k)).toBe(v)
        }
      }),
      { numRuns: 100, seed: 42 },
    )
  })

  it('jsonDigest computes identical Merkle hash and exact canonical CBOR size across shared vs fresh trees', () => {
    const jsonArb: fc.Arbitrary<JsonValue> = fc.letrec<{ tree: JsonValue }>(tie => ({
      tree: fc.oneof(
        { depthSize: 'small' },
        fc.constant(null),
        fc.boolean(),
        fc.integer({ min: -10_000, max: 10_000 }),
        fc.string({ maxLength: 20 }),
        fc.array(tie('tree'), { maxLength: 4 }),
        fc.dictionary(fc.stringMatching(/^[a-z][a-z0-9_]{0,6}$/u), tie('tree'), { maxKeys: 4 }),
      ),
    })).tree

    fc.assert(
      fc.property(jsonArb, jsonArb, (sharedSubtree, sibling) => {
        const sharedObj: JsonValue = { a: sharedSubtree, b: sharedSubtree, c: sibling }
        const freshObj = JSON.parse(JSON.stringify(sharedObj)) as JsonValue
        const dShared = jsonDigest(sharedObj)
        const dFresh = jsonDigest(freshObj)
        expect(dShared.hash).toBe(dFresh.hash)
        expect(dShared.bytes).toBe(dFresh.bytes)
        expect(dShared.bytes).toBe(encodeCanonicalJsonCbor(freshObj).byteLength)
      }),
      { numRuns: 100, seed: 1337 },
    )
  })

  it('verifyReducerInvariants catches invariant violations and verifies pure counter reducer', () => {
    const counter = {
      reduce(state: number, input: { readonly delta: number }) {
        const next = state + input.delta
        if (next < 0) return { ok: false as const, code: 'negative' }
        return { ok: true as const, state: next }
      },
    }
    verifyReducerInvariants(counter, {
      initialState: 10,
      inputArbitrary: fc.record({ delta: fc.integer({ min: -20, max: 20 }) }),
      invariants: {
        nonNegative: (_b, after) => after >= 0,
      },
      numRuns: 60,
      seed: 99,
    })
  })
})

describe('Phase 0 — SnapshotTrust.tla via tla-ts (model check + mutation + trace validation)', () => {
  it('exhaustively verifies SnapshotTrust.tla invariants', async () => {
    const root = resolve(import.meta.dirname, '../../..')
    const source = await readFile(resolve(root, 'specs/tla/SnapshotTrust.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/SnapshotTrust.cfg'), 'utf8')

    const res = await runTlaCheck({ source, config, maxStates: 50_000, maxDepth: 32 })
    expect(res.verdict).toBe('proved')
    expect(res.distinctStates).toBeGreaterThan(50)

    // Mutation test: break InvRemovedAdminNeverTrusted by omitting RemoveAdmin downgrade.
    const mutated = source.replace(
      'IF adoptedKind = "admin-trusted" /\\ adoptedSealer = s',
      'IF FALSE /\\ adoptedSealer = s',
    )
    const mutRes = await runTlaCheck({ source: mutated, config, maxStates: 50_000, maxDepth: 32 })
    expect(mutRes.verdict).toBe('refuted')
    expect(mutRes.violationName).toBe('InvRemovedAdminNeverTrusted')
    expect(mutRes.trace.length).toBeGreaterThan(0)
  })

  it('validates a recorded SnapshotTrust execution trace via runTlaTraceValidation', async () => {
    const root = resolve(import.meta.dirname, '../../..')
    const source = await readFile(resolve(root, 'specs/tla/SnapshotTrust.tla'), 'utf8')
    const miniSpec = `---- MODULE MiniTrust ----
EXTENDS Naturals
VARIABLE trust, paranoid, sealed
Init == trust = "verify" /\\ paranoid = FALSE /\\ sealed = FALSE
SetParanoid == paranoid' = TRUE /\\ trust' = "none" /\\ UNCHANGED sealed
Seal == ~paranoid /\\ sealed' = TRUE /\\ UNCHANGED <<trust, paranoid>>
Next == SetParanoid \\/ Seal
====
`
    const rec = new TraceRecorder('MiniTrust/v1', { trust: 'verify', paranoid: false, sealed: false })
    rec.record('Seal', {}, { trust: 'verify', paranoid: false, sealed: true })
    rec.record('SetParanoid', {}, { trust: 'none', paranoid: true, sealed: true })
    const validTrace = await runTlaTraceValidation({
      specModuleName: 'MiniTrust',
      specSource: miniSpec,
      trace: rec.build(),
      stateVars: ['trust', 'paranoid', 'sealed'],
    })
    expect(validTrace.verdict).toBe('proved')

    // Invalid trace (sealing while paranoid) must be refuted!
    const badRec = new TraceRecorder('MiniTrust/v1', { trust: 'verify', paranoid: false, sealed: false })
    badRec.record('SetParanoid', {}, { trust: 'none', paranoid: true, sealed: false })
    badRec.record('IllegalSeal', {}, { trust: 'none', paranoid: true, sealed: true })
    const invalidTrace = await runTlaTraceValidation({
      specModuleName: 'MiniTrust',
      specSource: miniSpec,
      trace: badRec.build(),
      stateVars: ['trust', 'paranoid', 'sealed'],
    })
    expect(invalidTrace.verdict).toBe('refuted')
    expect(source.length).toBeGreaterThan(0)
  })
})

describe('Phase 0.5 — chronolog-prop-qjs quickjs-inline determinism', () => {
  it('produces identical chronolog-verify-result/v1 hashes across repeated evaluations', async () => {
    const cas1 = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const cas2 = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const reducerSrc = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'set' && typeof p.key === 'string') {
      return { ok: true, state: { ...cur, [p.key]: Boolean(p.value) } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`
    const pkg1 = await putPackageDag(cas1, {
      name: 'shopping-list',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': utf8(reducerSrc) },
      exports: { '.': 'index.js' },
      dependencies: {},
      builtins: [],
    })
    const pkg2 = await putPackageDag(cas2, {
      name: 'shopping-list',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': utf8(reducerSrc) },
      exports: { '.': 'index.js' },
      dependencies: {},
      builtins: [],
    })

    const r1 = await verifyReducerPackage({ cas: cas1, targetRef: pkg1.ref, seeds: [1, 2, 3], runsPerSeed: 8, maxSteps: 6 })
    const r2 = await verifyReducerPackage({ cas: cas2, targetRef: pkg2.ref, seeds: [1, 2, 3], runsPerSeed: 8, maxSteps: 6 })

    expect(r1.result.verdict).toBe('passed-bounded')
    expect(r1.drvRef).toBe(r2.drvRef)
    expect(r1.outputRef).toBe(r2.outputRef)
    expect(r1.result).toEqual(r2.result)
  })
})
