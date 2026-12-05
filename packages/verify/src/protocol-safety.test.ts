import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex, interpretationInputId, type InterpretationInput } from '@chronolog/protocol'
import { ProtocolSafetyJournal } from '@chronolog/materializer'
import { configuration, ref, revision, statement, testSigningKeys } from '../../../test/interpretation-fixtures.js'
import { runTlaCheck } from './tla.js'

describe('Layer 3 — exact inputs and durable protocol safety', () => {
  it('is independent of fact discovery permutations and repeated deliveries', () => {
    fc.assert(fc.property(fc.array(fc.integer({ min: 0, max: 1000 }), { maxLength: 100 }), values => {
      const input: InterpretationInput = { format: 'chronolog-interpretation-input/v1', logId: ref(1), topic: 'application',
        definition: ref(2), facts: values.map(ref), imports: {}, baseline: null, proposalContext: {} }
      expect(interpretationInputId(input)).toBe(interpretationInputId({ ...input, facts: [...input.facts].reverse().concat(input.facts) }))
    }), { numRuns: 100 })
  })

  it('preserves one signing choice across arbitrary fence changes and application restores', async () => {
    const keys = await testSigningKeys()
    const decision = statement(configuration(keys), revision())
    await fc.assert(fc.asyncProperty(fc.array(fc.constantFrom('restore', 'recover', 'retry'), { maxLength: 20 }), async events => {
      const store = new MemoryBytesStore()
      const instance = { logId: decision.logId, topic: decision.topic, configuration: decision.configuration, epoch: decision.epoch,
        validator: bytesToHex(keys[0]!.publicKey()) }
      let journal = new ProtocolSafetyJournal(store, instance)
      await journal.create({ lock: null })
      let lease = await journal.acquire('initial', 0)
      const committed = await journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision,
        nextSafetyState: { lock: decision.revision }, outboundStatementIntents: [{ phase: 'precommit', statement: decision }] })
      const id = Object.keys(committed.intents)[0]!
      for (const [i, event] of events.entries()) {
        if (event === 'restore') await store.put('application-checkpoint:current', new Uint8Array([0]))
        if (event === 'recover') {
          journal = new ProtocolSafetyJournal(store, instance)
          lease = await journal.acquire(`recovery-${i}`, lease.fence)
        }
        if (event === 'retry') await journal.signCommittedIntent(lease, id, keys[0]!)
        expect((await journal.recover()).safety).toEqual({ lock: decision.revision })
      }
      await expect(journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision,
        nextSafetyState: { lock: 'different' }, outboundStatementIntents: [{ phase: 'precommit',
          statement: statement(configuration(keys), revision({ completeState: ref(999) })) }] })).rejects.toThrow('EQUIVOCATION')
    }), { numRuns: 20 })
  })
})

describe('Layer 1 — bounded protocol host model', () => {
  const root = resolve(import.meta.dirname, '../../..')
  async function model() {
    return { source: await readFile(resolve(root, 'specs/tla/ProtocolSafetyJournal.tla'), 'utf8'),
      config: await readFile(resolve(root, 'specs/tla/ProtocolSafetyJournal.cfg'), 'utf8') }
  }
  it('checks one signing slot, two candidate values, three fences, and arbitrary application restores', async () => {
    const result = await runTlaCheck({ ...await model(), maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(20)
  })
  it('refutes publication without the owner fence', async () => {
    const { source, config } = await model()
    const guarded = 'Publish == /\\ signedVote # 0 /\\ captured = fence'
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, 'Publish == /\\ signedVote # 0'), config, maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('NoFencedPublication')
  })
  it('refutes rebinding a durable vote slot after a conflicting proposal', async () => {
    const { source, config } = await model()
    const guarded = '/\\ (journalVote = 0 \\/ journalVote = v)'
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, '/\\ TRUE'), config, maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict).toBe('refuted')
    expect(['DurableBeforeSigning', 'DurableBeforePublication', 'NoEquivocation']).toContain(result.violationName)
  })
})
