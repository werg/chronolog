import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { decodeLogGenesis, encodeLogGenesis, genesisLogId, operationIdDigest, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import {
  AppendOnlyStrategy,
  ChronologicalStrategy,
  createInterpreterStrategy,
  DeriveStrategy,
  OrderKeyStrategy,
  type InterpreterHostConfig,
} from './interpreter-strategy.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { STANDARD_MODULE_IMPORTS, seedStandardModules } from './std-modules.js'
import type { KernelOperationInput } from './kernel.js'

async function makeFixture(options: {
  readonly privateLog?: boolean
  readonly interpretation?: LogGenesis['interpretation']
  readonly extraImports?: Record<string, string>
} = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await seedStandardModules(cas)
  const imports: Record<string, string> = { ...STANDARD_MODULE_IMPORTS }
  for (const [spec, src] of Object.entries(options.extraImports ?? {})) {
    const hash = await cas.put(utf8(src), [], 'public')
    imports[spec] = `cas:sha256-${hash}`
  }
  const interpretation = options.interpretation === undefined
    ? undefined
    : { ...options.interpretation, module: imports[options.interpretation.module] ?? options.interpretation.module }
  const genesis: LogGenesis = decodeLogGenesis(encodeLogGenesis({
    version: 1,
    privateLog: options.privateLog ?? false,
    executionEnvironment: 'on-log',
    salt: new Uint8Array(16),
    limits: { maxFuel: 200_000, maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 1024 * 1024, maxUpdatesPerOp: 16 },
    ...(interpretation === undefined ? {} : { interpretation }),
    initialTopics: {
      $reducers: { runtime: { js: 'quickjs-ng@1', builtins: { 'chronolog:crypto': 'crypto@5' } }, imports, topics: {} },
    },
  }))
  const logId = bytesToHex(genesisLogId(genesis))
  const sandbox = new QuickJsSandbox()
  const host: InterpreterHostConfig = {
    genesis,
    logId,
    sandbox,
    cas,
    blindHostMode: false,
    environment: {},
    opIdHexOf: input => bytesToHex(input.opId),
    visibilityOf: input => input.core.visibility,
    compareChronological: (a, b) => {
      if (a.core.authorTimestampMs !== b.core.authorTimestampMs) return a.core.authorTimestampMs < b.core.authorTimestampMs ? -1 : 1
      const idA = bytesToHex(a.opId), idB = bytesToHex(b.opId)
      return idA < idB ? -1 : idA > idB ? 1 : 0
    },
  }
  const makeOp = (id: string, ts: bigint, input: unknown): KernelOperationInput => {
    const core: OperationCore = {
      version: 1,
      logId: genesisLogId(genesis),
      author: new Uint8Array(1952),
      operationId: id,
      authorTimestampMs: ts,
      nonce: new Uint8Array(16),
      visibility: 'public',
      updates: [{ topic: 'notes', input: input as never }],
    }
    return { opId: operationIdDigest(core), core }
  }
  return { cas, genesis, host, sandbox, makeOp }
}

describe('InterpreterStrategy encapsulation', () => {
  it('selects ChronologicalStrategy with kind="chronological", prepares std CAS once, and sorts incrementally', async () => {
    const { cas, host, makeOp } = await makeFixture()
    const strategy = createInterpreterStrategy(host)
    expect(strategy).toBeInstanceOf(ChronologicalStrategy)
    expect(strategy.kind).toBe('chronological')
    expect(strategy.hasEmptyInitialDescription).toBe(true)
    expect(strategy.foldable).toBe(true)
    expect(strategy.stability).toBe('prefix')

    await strategy.prepare()
    const stdHash = STANDARD_MODULE_IMPORTS['chronolog/interpretation']!.slice(11)
    expect(await cas.get(stdHash, 'public')).not.toBeNull()

    const op2 = makeOp('b', 20n, 'b')
    const op1 = makeOp('a', 10n, 'a')
    const ordered = strategy.order([
      { id: bytesToHex(op2.opId), item: op2 },
      { id: bytesToHex(op1.opId), item: op1 },
    ])
    expect(ordered.map(o => o.core.operationId)).toEqual(['a', 'b'])
    strategy.dropPrefix(1)
    expect(strategy.contextFor({ v: 1 }, 'public')).toEqual({ v: 1 })
    expect(strategy.publicContextFor({ v: 1 })).toBeUndefined()
  })

  it('OrderKeyStrategy omits poison facts deterministically via typed InterpretationFailure without stalling', async () => {
    const { host, makeOp } = await makeFixture({
      interpretation: { module: 'app/ord', export: 'ord', mode: 'order-key', primary: 'authorTimestampMs' },
      extraImports: {
        'app/ord': `export const ord = { orderKey(f) { const v = f.updates[0].input; if (v.bad) throw new Error('boom'); return [v.p]; } };`,
      },
    })
    const strategy = createInterpreterStrategy(host)
    expect(strategy).toBeInstanceOf(OrderKeyStrategy)
    expect(strategy.kind).toBe('order-key')
    expect(strategy.stability).toBe('prefix')

    const good1 = makeOp('g1', 10n, { p: 2 })
    const good2 = makeOp('g2', 10n, { p: 1 })
    const bad = makeOp('bad', 10n, { bad: true })
    await strategy.plan({
      inputs: [good1, bad, good2],
      originalInputs: [good1, bad, good2],
      frontierOrderLength: 0,
      frontierOpIds: new Set(),
      fixedInterpretationInputs: null,
      fixedPlan: () => Promise.reject(new Error('unused')),
    })
    expect(strategy.isOmitted(bytesToHex(bad.opId))).toBe(true)
    expect(strategy.isOmitted(bytesToHex(good1.opId))).toBe(false)
    const ordered = strategy.order([
      { id: bytesToHex(good1.opId), item: good1 },
      { id: bytesToHex(good2.opId), item: good2 },
    ])
    expect(ordered.map(o => o.core.operationId)).toEqual(['g2', 'g1'])
  })

  it('AppendOnlyStrategy halts height advancement on missing op or envelope digest and advances once complete', async () => {
    const { host, makeOp } = await makeFixture({
      interpretation: { module: 'chronolog/interpretation', export: 'settlementOrder', mode: 'append-only' },
    })
    const strategy = createInterpreterStrategy(host)
    expect(strategy).toBeInstanceOf(AppendOnlyStrategy)
    expect(strategy.kind).toBe('append-only')

    const op1 = makeOp('h1', 200n, 'h1')
    const op2 = makeOp('h2', 100n, 'h2')
    const id1 = bytesToHex(op1.opId)
    const id2 = bytesToHex(op2.opId)

    // Height 1 missing op1 + height 2 has an unmapped envelope digest -> must halt at height 0!
    const p1 = await strategy.plan({
      inputs: [op2],
      originalInputs: [op2],
      frontierOrderLength: 0,
      frontierOpIds: new Set(),
      fixedInterpretationInputs: null,
      fixedPlan: () => Promise.reject(new Error('unused')),
      settlementBatches: [
        { partition: 'log', height: 1, opIds: [id1] },
        { partition: 'log', height: 2, opIds: [id2], missingIds: ['envelope/deadbeef'] },
      ],
    })
    expect(p1.requirements).toEqual([id1])

    // Once op1 arrives and height 2 has no missingIds, height 1 precedes height 2 even though t=200 > t=100!
    const p2 = await strategy.plan({
      inputs: [op2, op1],
      originalInputs: [op2, op1],
      frontierOrderLength: 0,
      frontierOpIds: new Set(),
      fixedInterpretationInputs: null,
      fixedPlan: () => Promise.reject(new Error('unused')),
      settlementBatches: [
        { partition: 'log', height: 1, opIds: [id1] },
        { partition: 'log', height: 2, opIds: [id2] },
      ],
    })
    expect(p2.requirements).toEqual([])
    expect(p2.selection).toEqual([id1, id2])
  })

  it('DeriveStrategy scopes contexts per partition on private logs and leaves public logs unpartitioned', async () => {
    const priv = await makeFixture({
      privateLog: true,
      interpretation: { module: 'app/d', export: 'd', mode: 'derive' },
      extraImports: { 'app/d': `export const d = { derive(i) { return { commands: i.facts.map(f => f.id), context: {} }; } };` },
    })
    const strategy = createInterpreterStrategy(priv.host)
    expect(strategy).toBeInstanceOf(DeriveStrategy)
    expect(strategy.kind).toBe('derive')
    expect(strategy.foldable).toBe(false)
    const scoped = { format: 'chronolog-scoped-interpretation-context/v1', domains: { public: { a: 1 }, g1: { b: 2 } } }
    expect(strategy.contextFor(scoped, 'public')).toEqual({ a: 1 })
    expect(strategy.contextFor(scoped, 'g1')).toEqual({ b: 2 })
    expect(strategy.publicContextFor(scoped)).toEqual({ a: 1 })
  })
})
