import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, type SigningPrivateKey } from '@chronolog/protocol'
import { MemoryBytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { certify, configuration, ref, revision, statement, testSigningKeys } from '../../../test/interpretation-fixtures.js'
import { ProtocolSafetyJournal, type ProtocolInstance, type ProtocolLease } from './protocol-host.js'

describe('durable protocol safety and delivery', () => {
  let keys: readonly SigningPrivateKey[]
  let instance: ProtocolInstance
  beforeAll(async () => {
    keys = await testSigningKeys()
    const value = statement(configuration(keys), revision())
    instance = { logId: value.logId, topic: value.topic, configuration: value.configuration, epoch: value.epoch,
      validator: bytesToHex(keys[0]!.publicKey()) }
  })

  async function opened(store = new MemoryBytesStore()): Promise<{ journal: ProtocolSafetyJournal; lease: ProtocolLease; store: MemoryBytesStore }> {
    const journal = new ProtocolSafetyJournal(store, instance)
    await journal.create({ lock: null })
    return { journal, lease: await journal.acquire('process-a', 0), store }
  }

  it('requires an atomic store and refuses empty recovery of an existing signing identity', async () => {
    expect(() => new ProtocolSafetyJournal({ get: async () => null, put: async () => {} }, instance)).toThrow('ATOMIC_STORE')
    const journal = new ProtocolSafetyJournal(new MemoryBytesStore(), instance)
    await expect(journal.recover()).rejects.toThrow('SAFETY_STATE_MISSING')
  })

  it('commits safety and exact intent together before signing and publication', async () => {
    const { journal, lease } = await opened()
    await expect(journal.signCommittedIntent(lease, ref(99), keys[0]!)).rejects.toThrow('INTENT_NOT_COMMITTED')
    const before = await journal.recover()
    const after = await journal.appendSafetyTransition({
      lease, expectedJournalRevision: before.revision, nextSafetyState: { lock: 'value-a' },
      outboundStatementIntents: [{ phase: 'precommit', statement: statement(configuration(keys), revision()) }],
    })
    const [intent] = Object.values(after.intents)
    expect(after.safety).toEqual({ lock: 'value-a' })
    await expect(journal.publish(lease, intent!.id, async () => true)).rejects.toThrow('INTENT_UNSIGNED')
    const signature = await journal.signCommittedIntent(lease, intent!.id, keys[0]!)
    expect(signature.phase).toBe('precommit')
    const seen: string[] = []
    expect(await journal.publish(lease, intent!.id, async message => {
      const current = await journal.recover()
      expect(current.intents[message.id]!.attempts).toBe(1)
      expect(current.intents[message.id]!.signature).not.toBeNull()
      seen.push(message.id)
      return true
    })).toBe('acknowledged')
    await journal.publish(lease, intent!.id, async () => { throw new Error('acknowledged delivery should not repeat') })
    expect(seen).toEqual([intent!.id])
  })

  it('preserves locks and signing slots across application restore and fenced owner recovery', async () => {
    const { journal, lease, store } = await opened()
    const current = await journal.recover()
    const committed = await journal.appendSafetyTransition({
      lease, expectedJournalRevision: current.revision, nextSafetyState: { lock: 'value-a' },
      outboundStatementIntents: [{ phase: 'precommit', statement: statement(configuration(keys), revision()) }],
    })
    await store.put('application-checkpoint:current', new TextEncoder().encode('old application state'))
    const recovered = new ProtocolSafetyJournal(store, instance)
    const nextLease = await recovered.acquire('process-b', lease.fence)
    expect((await recovered.recover()).safety).toEqual({ lock: 'value-a' })
    await expect(journal.signCommittedIntent(lease, Object.keys(committed.intents)[0]!, keys[0]!)).rejects.toThrow('FENCED')
    await expect(recovered.appendSafetyTransition({
      lease: nextLease, expectedJournalRevision: (await recovered.recover()).revision, nextSafetyState: { lock: 'value-b' },
      outboundStatementIntents: [{ phase: 'precommit', statement: statement(configuration(keys), revision({ completeState: ref(91) })) }],
    })).rejects.toThrow('EQUIVOCATION')
    await expect(recovered.create({ lock: null })).rejects.toThrow('JOURNAL_EXISTS')
  })

  it('retries the same signed durable identity after a lost acknowledgment', async () => {
    const { journal, lease, store } = await opened()
    const committed = await journal.appendSafetyTransition({
      lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: { lock: true },
      outboundStatementIntents: [{ phase: 'precommit', statement: statement(configuration(keys), revision()) }],
    })
    const id = Object.keys(committed.intents)[0]!
    await journal.signCommittedIntent(lease, id, keys[0]!)
    const destination = new Set<string>()
    await expect(journal.publish(lease, id, async message => { destination.add(message.id); throw new Error('connection lost after delivery') })).rejects.toThrow('connection lost')
    const recovered = new ProtocolSafetyJournal(store, instance)
    const newLease = await recovered.acquire('process-b', lease.fence)
    await recovered.publish(newLease, id, async message => { destination.add(message.id); return true })
    expect(destination.size).toBe(1)
    expect((await recovered.recover()).intents[id]).toMatchObject({ attempts: 2, acknowledged: true })
  })

  it('does not expose effects or signatures after failed persistence', async () => {
    class FailingStore extends MemoryBytesStore {
      fail = false
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        if (this.fail) throw new Error('disk failure')
        return super.conditionalBatch(condition, changes, options)
      }
    }
    const store = new FailingStore()
    const { journal, lease } = await opened(store)
    store.fail = true
    await expect(journal.apply(lease, { step: () => ({
      safety: { lock: true }, statements: [{ phase: 'precommit', statement: statement(configuration(keys), revision()) }],
      effects: [{ kind: 'execute', request: 'candidate-1', input: {} }],
    }) }, { instance: journal.id, generation: lease.generation, request: 'event-1', input: {} })).rejects.toThrow('disk failure')
    expect((await journal.recover()).intents).toEqual({})
    expect((await journal.recover()).safety).toEqual({ lock: null })
  })

  it('rejects stale asynchronous completions and context substitution', async () => {
    const { journal, lease } = await opened()
    const program = { step: () => ({ safety: {}, statements: [], effects: [] }) }
    await expect(journal.apply(lease, program, { instance: journal.id, generation: lease.generation - 1, request: 'old', input: {} })).rejects.toThrow('STALE_EVENT')
    await expect(journal.appendSafetyTransition({
      lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: { ...statement(configuration(keys), revision()), topic: 'foreign' } }],
    })).rejects.toThrow('INTENT_CONTEXT')
  })

  it('closes an epoch durably while allowing only its committed terminal signature', async () => {
    const { journal, lease, store } = await opened()
    const old = await journal.appendSafetyTransition({
      lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'prevote', statement: statement(configuration(keys), revision()) }],
    })
    const closed = await journal.appendSafetyTransition({
      lease, expectedJournalRevision: old.revision, nextSafetyState: { closed: true }, close: true,
      outboundStatementIntents: [{ phase: 'precommit', statement: statement(configuration(keys), revision(), {
        claims: ['agreement', 'governance'], context: { kind: 'epoch-activation' },
      }) }],
    })
    const terminal = Object.values(closed.intents).find(intent => intent.terminal)!
    await journal.signCommittedIntent(lease, terminal.id, keys[0]!)
    await expect(journal.signCommittedIntent(lease, Object.keys(old.intents)[0]!, keys[0]!)).rejects.toThrow('EPOCH_CLOSED')
    const recovered = new ProtocolSafetyJournal(store, instance)
    const freshLease = await recovered.acquire('new-process', lease.fence)
    await expect(recovered.appendSafetyTransition({
      lease: freshLease, expectedJournalRevision: (await recovered.recover()).revision, nextSafetyState: {}, outboundStatementIntents: [],
    })).rejects.toThrow('EPOCH_CLOSED')
  })

  it('closes retired positions before archival and resumes safely after a disk failure between those commits', async () => {
    class InterruptedArchive extends MemoryBytesStore {
      armed = false
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        if (this.armed && changes.some(change => change.key.includes(':archive:'))) { this.armed = false; throw new Error('archive disk failure') }
        return super.conditionalBatch(condition, changes, options)
      }
    }
    const store = new InterruptedArchive(), config = configuration(keys), decision = statement(config, revision())
    const journal = new ProtocolSafetyJournal(store, instance, { maxIntents: 2 })
    await journal.create({ lock: null })
    const lease = await journal.acquire('first', 0)
    const committed = await journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: decision }, { phase: 'prevote', statement: decision }] })
    const signed = Object.values(committed.intents).find(intent => intent.phase === 'precommit')!, unsigned = Object.values(committed.intents).find(intent => intent.phase === 'prevote')!
    const signature = await journal.signCommittedIntent(lease, signed.id, keys[0]!)
    const accepted = await certify(keys.slice(0, 3), config, revision(), {}, ['agreement', 'execution', 'interpretation'])
    store.armed = true
    await expect(journal.retireThrough(lease, accepted)).rejects.toThrow('archive disk failure')
    expect((await journal.recover()).closedThrough).toBe(0)
    await expect(journal.signCommittedIntent(lease, unsigned.id, keys[0]!)).rejects.toThrow('POSITION_RETIRED')
    expect(await journal.signCommittedIntent(lease, signed.id, keys[0]!)).toEqual(signature)
    const recovered = new ProtocolSafetyJournal(store, instance, { maxIntents: 2 }), fresh = await recovered.acquire('after-crash', lease.fence)
    const retired = await recovered.retireThrough(fresh, accepted)
    expect(retired.intents).toEqual({}); expect(retired.slots).toEqual({}); expect(retired.closedThrough).toBe(0)
    expect((await recovered.getStatementIntent(decision, 'precommit'))?.signature).toEqual(signature)
    expect((await recovered.getStatementIntent(decision, 'prevote'))?.signature).toBeNull()
    await expect(recovered.signCommittedIntent(fresh, unsigned.id, keys[0]!)).rejects.toThrow('POSITION_RETIRED')
    await expect(recovered.appendSafetyTransition({ lease: fresh, expectedJournalRevision: retired.revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: { ...decision, round: 99 } }] })).rejects.toThrow('POSITION_RETIRED')
    const next = await recovered.appendSafetyTransition({ lease: fresh, expectedJournalRevision: retired.revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: { ...decision, position: 1 } }] })
    expect(Object.keys(next.intents)).toHaveLength(1)
    await expect(journal.retireThrough(lease, accepted)).rejects.toThrow('FENCED')
  })

  it('keeps the active intent bound independent of successful lifetime progress and preserves archived signatures', async () => {
    const config = configuration(keys), store = new MemoryBytesStore(), journal = new ProtocolSafetyJournal(store, instance, { maxIntents: 1 })
    await journal.create({}); const lease = await journal.acquire('long-running', 0)
    for (let position = 0; position < 8; position++) {
      const decision = statement(config, revision(), { position })
      const committed = await journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision,
        nextSafetyState: { position }, outboundStatementIntents: [{ phase: 'precommit', statement: decision }] })
      const signature = await journal.signCommittedIntent(lease, Object.keys(committed.intents)[0]!, keys[0]!)
      const accepted = await certify(keys.slice(0, 3), config, revision(), { position }, ['agreement', 'execution', 'interpretation'])
      const retired = await journal.retireThrough(lease, accepted)
      expect(Object.keys(retired.intents)).toHaveLength(0)
      expect(retired.closedThrough).toBe(position)
      expect((await journal.getStatementIntent(decision, 'precommit'))?.signature).toEqual(signature)
    }
  })


  it('finishes in-flight publication through retirement without resurrecting active signing state', async () => {
    const { journal, lease, store } = await opened(), config = configuration(keys), decision = statement(config, revision())
    const record = await journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: decision }] })
    const id = Object.keys(record.intents)[0]!, signature = await journal.signCommittedIntent(lease, id, keys[0]!)
    const accepted = await certify(keys.slice(0, 3), config, revision(), {}, ['agreement', 'execution', 'interpretation'])
    let entered!: () => void, release!: () => void
    const started = new Promise<void>(resolve => { entered = resolve }), delivered = new Promise<void>(resolve => { release = resolve })
    const publishing = journal.publish(lease, id, async message => { expect(message.signature).toEqual(signature); entered(); await delivered; return true })
    await started
    await journal.retireThrough(lease, accepted)
    release()
    expect(await publishing).toBe('acknowledged')
    expect((await journal.recover()).intents).toEqual({})
    expect((await journal.getStatementIntent(decision, 'precommit'))?.signature).toEqual(signature)
    const recovered = new ProtocolSafetyJournal(store, instance), fresh = await recovered.acquire('publisher-recovery', lease.fence)
    expect(await recovered.publish(fresh, id, async () => { throw new Error('acknowledged archive delivered twice') })).toBe('acknowledged')
  })

  it('retries an unacknowledged archived statement after restart with identical signed bytes', async () => {
    const { journal, lease, store } = await opened(), config = configuration(keys), decision = statement(config, revision())
    const record = await journal.appendSafetyTransition({ lease, expectedJournalRevision: (await journal.recover()).revision, nextSafetyState: {},
      outboundStatementIntents: [{ phase: 'precommit', statement: decision }] })
    const id = Object.keys(record.intents)[0]!, signature = await journal.signCommittedIntent(lease, id, keys[0]!)
    expect(await journal.publish(lease, id, async () => false)).toBe('retry')
    await journal.retireThrough(lease, await certify(keys.slice(0, 3), config, revision(), {}, ['agreement', 'execution', 'interpretation']))
    const recovered = new ProtocolSafetyJournal(store, instance), fresh = await recovered.acquire('publisher-recovery', lease.fence)
    expect(await recovered.publish(fresh, id, async message => { expect(message.signature).toEqual(signature); return true })).toBe('acknowledged')
    expect((await recovered.recover()).intents).toEqual({})
  })

})
