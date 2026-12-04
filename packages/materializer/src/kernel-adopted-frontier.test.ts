/**
 * A kernel resting on an adopted snapshot frontier (`restoreVerifiedFrontier`) holds no ops before
 * it. The frontier is fold checkpoint 0, so a late op after the frontier but before folded ops
 * rewinds there and matches a full replica; `adoptedFrontierCache` is the base a rebuilt kernel
 * resumes from; and with `parkBeforeFrontier` an op that may sort before the frontier is parked as
 * a `history/<opId>` dependency instead of throwing KERNEL_FRONTIER_REWIND.
 */
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { CAS_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

const AUTHOR = new Uint8Array(1952).fill(0xa1)
const LIMITS = { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 }
// Order-sensitive: the state is the sequence of applied values.
const REDUCER = `export default { reduce(s, tx) { return { ok: true, state: { seq: [...((s && s.seq) || []), tx.payload.v] } } } };`

async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: { $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:cas': CAS_BUILTIN_ID } }, imports: {}, topics: { x: { module } } } },
    limits: LIMITS,
    salt: new Uint8Array(16).fill(9),
  }
  const probe = new TopicKernel({ genesis, cas })
  const logId = probe.logId
  probe.dispose()
  let n = 0
  const op = (ts: number, v: string): KernelOperationInput => {
    const nonce = new Uint8Array(16)
    new DataView(nonce.buffer).setUint32(0, ++n)
    const core: OperationCore = { version: 1, logId, author: AUTHOR, operationId: `op-${n}`, authorTimestampMs: BigInt(ts), nonce, visibility: 'public', updates: [{ topic: 'x', input: { v } }] }
    return { opId: operationIdDigest(core), core, verified: true }
  }
  return { genesis, cas, op }
}

describe('adopted snapshot frontier', () => {
  it('detaches exported caches so caller mutation cannot corrupt a later verified receipt', async () => {
    const { genesis, cas, op } = await setup()
    const source = new TopicKernel({ genesis, cas })
    const restored = new TopicKernel({ genesis, cas })
    try {
      const first = op(1_000, 'honest')
      await source.materialize([first])
      const candidate = source.exportMaterializedCache()
      ;(candidate.topics.x as { seq: string[] }).seq.push('forged')
      const outcome = candidate.outcomes[0] as unknown as { outcome: string }
      outcome.outcome = 'rejected'
      expect(source.topic('x')).toEqual({ seq: ['honest'] })
      expect(source.exportMaterializedCache().outcomes[0]?.outcome).toBe('accepted')
      const second = op(2_000, 'later')
      await source.materialize([first, second])
      expect(await restored.restoreVerifiedFrontier(source.exportVerifiedFrontier())).toBe(true)
      expect(restored.topic('x')).toEqual({ seq: ['honest', 'later'] })
    } finally { source.dispose(); restored.dispose() }
  })

  it('rewinds a late op after the frontier to fold checkpoint 0, and resumes a rebuilt kernel from it', async () => {
    const { genesis, cas, op } = await setup()
    const history = Array.from({ length: 6 }, (_, i) => op(1_000 + i, `h${i}`))
    const full = new TopicKernel({ genesis, cas })
    await full.materialize(history)
    const frontier = full.exportVerifiedFrontier()
    // A replica adopts the frontier after `history` and holds none of those ops.
    const thin = new TopicKernel({ genesis, cas, fold: { high: 8, keep: 2, checkpoint: 4 } })
    expect(await thin.restoreVerifiedFrontier(full.exportVerifiedFrontier())).toBe(true)
    expect(thin.hasAdoptedFrontier).toBe(true)
    expect(thin.frontierHeld(() => false)).toBe(false)
    const later = Array.from({ length: 20 }, (_, i) => op(2_000 + i * 10, `l${i}`))
    await thin.materialize(later)
    await thin.materialize(later) // an idle pass folds the settled prefix
    expect(thin.archivedCount).toBeGreaterThan(0)
    // Late, but after the frontier: sorts before folded ops, so it rewinds to checkpoint 0.
    const late = op(1_500, 'late')
    const result = await thin.materialize([...later, late])
    expect(result.pendingDependencies).toEqual([])
    await full.materialize([...history, ...later, late])
    expect(thin.topic('x')).toEqual(full.topic('x'))
    expect(thin.revision().stateRoot).toBe(full.revision().stateRoot)

    // The frontier itself, without anything applied after it.
    const base = await thin.adoptedFrontierCache()
    expect(base).not.toBeNull()
    expect((base!.topics.x as { seq: string[] }).seq).toEqual(history.map((_, i) => `h${i}`))
    const rebuilt = new TopicKernel({ genesis, cas })
    expect(await rebuilt.restoreVerifiedFrontier(frontier)).toBe(true)
    await rebuilt.materialize([...later, late])
    expect(rebuilt.revision().stateRoot).toBe(full.revision().stateRoot)
    for (const k of [full, thin, rebuilt]) k.dispose()
  })

  it('parks an op that may sort before the frontier instead of throwing, and keeps applying later ops', async () => {
    const { genesis, cas, op } = await setup()
    const history = Array.from({ length: 4 }, (_, i) => op(1_000 + i, `h${i}`))
    const full = new TopicKernel({ genesis, cas })
    await full.materialize(history)
    const thin = new TopicKernel({ genesis, cas })
    expect(await thin.restoreVerifiedFrontier(full.exportVerifiedFrontier())).toBe(true)
    const early = op(1_001, 'early')
    const after = op(5_000, 'after')
    await expect(thin.materialize([early, after])).rejects.toThrow('KERNEL_FRONTIER_REWIND')
    const parked = await thin.materialize([early, after], { parkBeforeFrontier: true })
    expect(parked.pendingDependencies).toEqual([`history/${bytesToHex(early.opId)}`])
    expect(parked.skippedOpIds).toContain(bytesToHex(early.opId))
    // The adopted state is kept and the later op applies on top of it.
    expect((thin.topic('x') as { seq: string[] }).seq).toEqual(['h0', 'h1', 'h2', 'h3', 'after'])
    for (const k of [full, thin]) k.dispose()
  })
})
