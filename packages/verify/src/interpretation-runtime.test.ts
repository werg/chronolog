import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, INTERPRETATION_LIMITS, generateSigningKeyPair, operationIdDigest, topicRevisionId, type LogGenesis, type OperationCore, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '@chronolog/materializer'
import { CHRONOLOGICAL_INTERPRETATION, deriveInterpretation } from '../../materializer/src/interpretation-program.js'
import { QuickJsSandbox } from '../../materializer/src/quickjs-sandbox.js'
import { STD_INTERPRETATION_SOURCE } from '../../materializer/src/std/interpretation.js'

async function fixture(interpreter?: string) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const app = await cas.put(utf8(`export default {
    reduce(state, tx, ctx) {
      if (tx.payload.revoke) return { ok: true, state };
      if (ctx.views.allowed === false) ctx.reject('revoked');
      return { ok: true, state: [...(state || []), tx.payload.value], events: [{ topic: 'changed', payload: tx.payload.value }] };
    },
    query(state, query, ctx) {
      if (query?.fail) ctx.reject('CURSOR_RESET_REQUIRED', 'The captured page has changed');
      return { state, allowed: ctx.views.allowed ?? null };
    }
  }`), [], 'public')
  const program = await cas.put(utf8(interpreter ?? STD_INTERPRETATION_SOURCE), [], 'public')
  const genesis: LogGenesis = {
    version: 1, privateLog: false,
    interpretation: { module: `cas:sha256-${program}`, export: interpreter === undefined ? 'chronological' : 'default' },
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: { app: `cas:sha256-${app}` }, topics: { values: { module: 'app' } } }, values: [] },
    limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 },
    salt: new Uint8Array(16).fill(19),
  }
  const author = await generateSigningKeyPair()
  const kernel = new TopicKernel({ genesis, cas })
  const operation = (id: string, time: number, value: number, revoke = false): KernelOperationInput => {
    const core: OperationCore = { version: 1, logId: kernel.logId, author: author.publicKeyBytes,
      operationId: id, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time % 256),
      visibility: 'public', updates: [{ topic: 'values', input: { value, revoke } }] }
    return { core, opId: operationIdDigest(core) }
  }
  return { cas, store, genesis, kernel, operation }
}

describe('exact-cut production interpretation', () => {
  it('is independent of discovery history, acceptance view, and physical folding', async () => {
    const f = await fixture()
    const facts = Array.from({ length: 10 }, (_, index) => f.operation(`request-${index}`, index + 1, index))
    const folded = new TopicKernel({ genesis: f.genesis, cas: f.cas, snapshotInterval: 2, fold: { high: 4, keep: 2, checkpoint: 2 } })
    try {
      for (let count = 1; count <= facts.length; count++) await folded.materialize(facts.slice(0, count))
      await folded.materialize(facts)
      await f.kernel.materialize([...facts].reverse())
      expect(folded.revision().digest).toBe(f.kernel.revision().digest)
      expect(f.kernel.revision('final').digest).toBe(f.kernel.revision('local').digest)
      expect(f.kernel.revision().digest).toBe(topicRevisionId(f.kernel.revision().computation!))
      expect(f.kernel.interpretation?.plan.commands).toEqual(facts.map(fact => bytesToHex(fact.opId)))
      expect(f.kernel.interpretation?.plan.semanticBase).toBe(f.kernel.initialStateRoot)
    } finally { folded.dispose(); f.kernel.dispose() }
  })

  it('rejects an oversized cut before loading or executing its originals and preserves the committed revision', async () => {
    const f = await fixture()
    const first = f.operation('accepted-before-capacity-failure', 1, 7)
    let loads = 0
    const load = async (): Promise<void> => { loads++; throw new Error('OVERSIZED_CUT_MUST_NOT_EXECUTE') }
    try {
      await f.kernel.materialize([first])
      const revision = f.kernel.revision(), outcomes = [...f.kernel.outcomes]
      // Deferred authenticated-order metadata isolates the cut bound from original-byte loading.
      const overflow = Array.from({ length: INTERPRETATION_LIMITS.maxFacts + 1 }, (_, index): KernelOperationInput => {
        const opId = new Uint8Array(32)
        new DataView(opId.buffer).setUint32(28, index, false)
        return {
          opId, load, verified: true,
          order: { logId: f.kernel.logId, author: first.core.author, authorTimestampMs: BigInt(index + 2), visibility: 'public' },
          get core(): OperationCore { throw new Error('OVERSIZED_CUT_MUST_NOT_LOAD') },
        }
      })
      await expect(f.kernel.materialize([first, ...overflow])).rejects.toThrow('INTERPRETATION_INVALID:facts')
      expect(loads).toBe(0)
      expect(f.kernel.revision()).toEqual(revision)
      expect(f.kernel.outcomes).toEqual(outcomes)
      expect(f.kernel.topic('values')).toEqual([7])
      await f.kernel.materialize([first])
      expect(f.kernel.revision()).toEqual(revision)
    } finally { f.kernel.dispose() }
  })

  it('checks the optimized chronological index against its pinned sandbox program', async () => {
    const f = await fixture()
    const sandbox = new QuickJsSandbox()
    try {
      expect(f.genesis.interpretation).toEqual(CHRONOLOGICAL_INTERPRETATION)
      await fc.assert(fc.asyncProperty(fc.uniqueArray(fc.integer({ min: 1, max: 1000 }), { minLength: 1, maxLength: 12 }), async times => {
        const facts = times.map((time, index) => f.operation(`r-${index}`, time, index))
        const result = await deriveInterpretation({ genesis: f.genesis, logId: f.kernel.logIdHex, sandbox, cas: f.cas, facts, environment: {} })
        await f.kernel.materialize(facts)
        expect(f.kernel.interpretation?.plan.commands).toEqual(result.commands)
      }), { numRuns: 12 })
    } finally { sandbox.dispose(); f.kernel.dispose() }
  })

  it('refuses private custom interpretation until each owner has scoped inputs and context', async () => {
    const f = await fixture('export default { derive(input) { return { commands: input.facts.map(f => f.id), context: {} }; } }')
    try {
      for (const blindHostMode of [false, true]) {
        expect(() => new TopicKernel({ genesis: { ...f.genesis, privateLog: true }, cas: f.cas, blindHostMode }))
          .toThrow('UNSUPPORTED_INTERPRETATION_SCOPE:private-program-requires-scoped-owner')
      }
      // A caller-controlled export name cannot masquerade as the pinned standard program.
      expect(() => new TopicKernel({ genesis: { ...f.genesis, privateLog: true,
        interpretation: { ...f.genesis.interpretation!, export: 'chronological' } }, cas: f.cas }))
        .toThrow('UNSUPPORTED_INTERPRETATION_SCOPE')
    } finally { f.kernel.dispose() }
  })

  it('runs custom ordering and retrospective authority as ordinary immutable program output', async () => {
    const f = await fixture(`export default { derive(input) {
      const allowed = !input.facts.some(fact => fact.updates.some(update => update.input.revoke));
      return { commands: input.facts.slice().sort((a,b) => Number(b.authorTimestampMs)-Number(a.authorTimestampMs)).map(fact => fact.id), context: { allowed } };
    } }`)
    const first = f.operation('first', 10, 1), second = f.operation('second', 20, 2), revoke = f.operation('revocation', 30, 0, true)
    try {
      await f.kernel.materialize([first, second])
      const previous = f.kernel.revision()
      expect(f.kernel.topic('values')).toEqual([2, 1])
      await f.kernel.materialize([second, revoke, first])
      expect(f.kernel.topic('values')).toEqual([])
      expect(f.kernel.outcomes.filter(outcome => outcome.rejectionCode === 'revoked')).toHaveLength(2)
      expect(await f.kernel.query('values')).toEqual({ state: [], allowed: false })
      expect(f.kernel.revision().digest).not.toBe(previous.digest)
      expect(topicRevisionId(previous.computation!)).toBe(previous.digest)
      const independent = new TopicKernel({ genesis: f.genesis, cas: f.cas })
      try {
        await independent.materialize([revoke, first, second])
        expect(independent.revision().digest).toBe(f.kernel.revision().digest)
      } finally { independent.dispose() }
    } finally { f.kernel.dispose() }
  })

  it('commits unselected facts to the cut and rejects forged selection IDs', async () => {
    const f = await fixture('export default { derive(input) { return { commands: [], context: {} }; } }')
    try {
      const empty = f.kernel.revision().digest
      await f.kernel.materialize([f.operation('unselected', 1, 1)])
      expect(f.kernel.topic('values')).toEqual([])
      expect(f.kernel.interpretation?.input.facts).toHaveLength(1)
      expect(f.kernel.revision().digest).not.toBe(empty)
    } finally { f.kernel.dispose() }
    const bad = await fixture("export default { derive() { return { commands: ['" + '1'.repeat(64) + "'], context: {} }; } }")
    try { await expect(bad.kernel.materialize([bad.operation('one', 1, 1)])).rejects.toThrow('INTERPRETATION_COMMAND_INVALID') }
    finally { bad.kernel.dispose() }
  })

  it('simulates a whole interpretation in an isolated content overlay', async () => {
    const f = await fixture(`export default { derive(input) {
      return { commands: input.facts.map(fact => fact.id),
        context: { allowed: !input.facts.some(fact => fact.updates.some(update => update.input.revoke)) } };
    } }`)
    const original = f.operation('original', 1, 10), revocation = f.operation('revocation', 2, 0, true)
    try {
      await f.kernel.materialize([original])
      const revision = f.kernel.revision(), outcomes = [...f.kernel.outcomes]
      const bytes = await f.store.entries()
      const simulation = await f.kernel.simulate(revocation)
      expect(simulation.ok).toBe(true)
      expect(simulation.changedTopics).toContain('values')
      expect(f.kernel.topic('values')).toEqual([10])
      expect(f.kernel.revision()).toEqual(revision)
      expect(f.kernel.outcomes).toEqual(outcomes)
      expect(await f.store.entries()).toEqual(bytes)
      await f.kernel.materialize([original, revocation])
      expect(f.kernel.topic('values')).toEqual([])
      expect(f.kernel.revision().stateRoot).toBe(simulation.stateRoot)
    } finally { f.kernel.dispose() }
  })

  it('retains the request result across wrapper retries and complete checkpoints', async () => {
    const f = await fixture()
    const original = f.operation('durable-request', 1, 7)
    const wrappers = Array.from({ length: 4 }, (_, n) => {
      const core = { ...original.core, nonce: new Uint8Array(16).fill(100 + n) }
      return { core, opId: operationIdDigest(core) }
    }).sort((a, b) => bytesToHex(a.opId).localeCompare(bytesToHex(b.opId)))
    const first = wrappers[0]!, retry = wrappers[1]!, retryAfterRestore = wrappers[2]!
    const restored = new TopicKernel({ genesis: f.genesis, cas: f.cas })
    try {
      await f.kernel.materialize([first, retry])
      expect(f.kernel.topic('values')).toEqual([7])
      expect(f.kernel.outcomes[1]).toMatchObject({ outcome: 'accepted', retryOf: bytesToHex(first.opId), events: [] })
      expect(f.kernel.outcomes.flatMap(outcome => outcome.events)).toHaveLength(1)
      expect(await restored.restoreVerifiedFrontier(f.kernel.exportVerifiedFrontier())).toBe(true)
      await restored.materialize([first, retry, retryAfterRestore])
      expect(restored.topic('values')).toEqual([7])
      expect(restored.outcomes.at(-1)).toMatchObject({ outcome: 'accepted', retryOf: bytesToHex(first.opId), events: [] })
      const conflict = f.operation('durable-request', 2, 99)
      await restored.materialize([first, retry, retryAfterRestore, conflict])
      expect(restored.outcomes.at(-1)).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation_conflict' })
      expect(restored.topic('values')).toEqual([7])
    } finally { restored.dispose(); f.kernel.dispose() }
  })

  it('rederives historical context through the same interpreter and verifies custom caches', async () => {
    const f = await fixture(`export default { derive(input) {
      return { commands: input.facts.map(fact => fact.id),
        context: { allowed: !input.facts.some(fact => fact.updates.some(update => update.input.revoke)) } };
    } }`)
    const first = f.operation('initial', 1, 5), revoke = f.operation('later-revoke', 2, 0, true)
    const replay = new TopicKernel({ genesis: f.genesis, cas: f.cas })
    try {
      await f.kernel.materialize([first, revoke])
      expect(await replay.restoreMaterializedCache(f.kernel.exportMaterializedCache(), [revoke, first])).toBe(true)
      expect(replay.revision().digest).toBe(f.kernel.revision().digest)
      const historical = await f.kernel.queryAt('values', null, { opId: bytesToHex(first.opId) })
      expect(historical.value).toEqual({ state: [5], allowed: true })
      expect(historical.revision.digest).toBe(topicRevisionId(historical.revision.computation!))
      expect(f.kernel.topic('values')).toEqual([])
    } finally { replay.dispose(); f.kernel.dispose() }
  })

  it('retains program-defined query recovery codes', async () => {
    const f = await fixture()
    try {
      await expect(f.kernel.query('values', { fail: true })).rejects.toMatchObject({
        name: 'KernelQueryError', code: 'CURSOR_RESET_REQUIRED', message: 'The captured page has changed',
      })
    } finally { f.kernel.dispose() }
  })

  it('preserves exact plans through a verified checkpoint continuation', async () => {
    const f = await fixture()
    const facts = [f.operation('a', 1, 1), f.operation('b', 2, 2)]
    const restored = new TopicKernel({ genesis: f.genesis, cas: f.cas })
    try {
      await f.kernel.materialize(facts)
      const frontier = f.kernel.exportVerifiedFrontier()
      expect(await restored.restoreVerifiedFrontier(frontier)).toBe(true)
      expect(restored.revision().digest).toBe(f.kernel.revision().digest)
      const next = f.operation('c', 3, 3)
      await restored.materialize([...facts, next])
      await f.kernel.materialize([...facts, next])
      expect(restored.revision().digest).toBe(f.kernel.revision().digest)
    } finally { restored.dispose(); f.kernel.dispose() }
  })

  it('withdraws stale context while unresolved fact requirements prevent certification', async () => {
    const f = await fixture(`export default { derive(input) {
      const requirements = input.views.required.filter(id => !input.facts.some(f => f.id === id));
      return { commands: input.facts.map(f => f.id), context: { allowed: requirements.length === 0 }, requirements };
    } }`)
    const first = f.operation('application', 1, 7), required = f.operation('required', 2, 0, true)
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas,
      interpretationEnvironment: { views: { required: [bytesToHex(required.opId)] } } })
    try {
      await kernel.materialize([first, required])
      expect(kernel.topic('values')).toEqual([7])
      expect(kernel.pendingDependencies).toEqual([])
      const complete = kernel.exportVerifiedFrontier()
      const partial = await kernel.materialize([first])
      expect(partial.pendingDependencies).toEqual([`history/${bytesToHex(required.opId)}`])
      expect(await kernel.query('values')).toEqual({ state: [], allowed: false })
      expect(() => kernel.exportVerifiedFrontier()).toThrow('VERIFIED_FRONTIER_INCOMPLETE')
      const fixed = TopicKernel.forFixedReplay({ genesis: f.genesis, cas: f.cas,
        interpretationEnvironment: { views: { required: [bytesToHex(required.opId)] } } }, [first])
      try { expect(await fixed.restoreVerifiedFrontier(complete)).toBe(false) }
      finally { fixed.dispose() }
      await kernel.materialize([required, first])
      expect(kernel.pendingDependencies).toEqual([])
      expect(await kernel.query('values')).toEqual({ state: [7], allowed: true })
      expect(() => kernel.exportVerifiedFrontier()).not.toThrow()
    } finally { kernel.dispose(); f.kernel.dispose() }
  })

  it('blocks stale reads when the current interpreter cannot load an original fact', async () => {
    const f = await fixture(`export default { derive(input) {
      return { commands: input.facts.map(f => f.id),
        context: { allowed: !input.facts.some(f => f.updates.some(u => u.input.revoke)) } };
    } }`)
    const original = f.operation('original', 1, 7), revoke = f.operation('revoke', 2, 0, true)
    try {
      await f.kernel.materialize([original])
      expect(await f.kernel.query('values')).toEqual({ state: [7], allowed: true })
      const unavailable = { ...revoke, load: async () => { throw new Error('absent signed bytes') } }
      expect((await f.kernel.materialize([original, unavailable])).pendingDependencies).toEqual([`op/${bytesToHex(revoke.opId)}`])
      expect(f.kernel.revision().complete).toBe(false)
      await expect(f.kernel.query('values')).rejects.toMatchObject({ name: 'MissingDependencyError' })
      expect(() => f.kernel.exportVerifiedFrontier()).toThrow('VERIFIED_FRONTIER_INCOMPLETE')
      await f.kernel.materialize([original, revoke])
      expect(f.kernel.revision().complete).toBe(true)
      expect(await f.kernel.query('values')).toEqual({ state: [], allowed: false })
    } finally { f.kernel.dispose() }
  })

  it('reports unresolved requirements even when commands and context are unchanged', async () => {
    const missing = 'f'.repeat(64)
    const f = await fixture(`export default { derive(input) {
      return { commands: [], context: {}, requirements: input.facts.length ? ['${missing}'] : [] };
    } }`)
    try {
      await f.kernel.materialize([])
      await f.kernel.materialize([f.operation('unselected', 1, 7)])
      expect(f.kernel.pendingDependencies).toEqual([`history/${missing}`])
      expect(() => f.kernel.exportVerifiedFrontier()).toThrow('VERIFIED_FRONTIER_INCOMPLETE')
      await f.kernel.materialize([])
      expect(f.kernel.pendingDependencies).toEqual([])
    } finally { f.kernel.dispose() }
    for (const requirements of [null, ['bogus'], [missing, missing], ['f'.repeat(64), 'a'.repeat(64)]]) {
      const bad = await fixture(`export default { derive() {
        return { commands: [], context: {}, requirements: ${JSON.stringify(requirements)} };
      } }`)
      try { await expect(bad.kernel.materialize([])).rejects.toThrow('INTERPRETATION_REQUIREMENT_INVALID') }
      finally { bad.kernel.dispose() }
    }
  })

  it('resumes only genuine prefixes of the pinned plan over one complete cut', async () => {
    const f = await fixture(`export default { derive(input) {
      return { commands: input.facts.slice().sort((a,b) => Number(b.authorTimestampMs)-Number(a.authorTimestampMs)).map(f => f.id),
        context: { count: input.facts.length } };
    } }`)
    const facts = [f.operation('first', 10, 1), f.operation('second', 20, 2), f.operation('third', 30, 3)]
    const fixed = TopicKernel.forFixedReplay({ genesis: f.genesis, cas: f.cas }, facts)
    let current = fixed
    const wrong = TopicKernel.forFixedReplay({ genesis: f.genesis, cas: f.cas }, facts)
    try {
      await f.kernel.materialize(facts)
      await fixed.materialize([])
      expect(await fixed.fixedReplayCommandIds()).toEqual([...facts].reverse().map(fact => bytesToHex(fact.opId)))
      await expect(wrong.materialize([facts[0]!])).rejects.toThrow('INTERPRETATION_PREFIX_REQUIRED')
      expect(wrong.topic('values')).toEqual([])
      for (const fact of [...facts].reverse()) {
        const next = current.forkFixedReplay()
        expect(await next.restoreVerifiedFrontier(current.exportVerifiedFrontier())).toBe(true)
        await next.materialize([fact])
        if (current !== fixed) current.dispose()
        current = next
      }
      expect(current.topic('values')).toEqual([3, 2, 1])
      expect(current.revision().digest).toBe(f.kernel.revision().digest)
      expect(current.interpretation?.input.facts).toEqual(f.kernel.interpretation?.input.facts)
      const differentCut = TopicKernel.forFixedReplay({ genesis: f.genesis, cas: f.cas }, facts.slice(1))
      try { expect(await differentCut.restoreVerifiedFrontier(current.exportVerifiedFrontier())).toBe(false) }
      finally { differentCut.dispose() }
    } finally { if (current !== fixed) current.dispose(); fixed.dispose(); wrong.dispose(); f.kernel.dispose() }
  })
})
