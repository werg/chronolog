import { checkedEntry } from './log-entries.js'
import { decodeAnyEntry } from '@chronolog/kernel'
import { written, held } from './entries.fixture.js'
import { perfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { type DomainProgram } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

async function openLog(now: () => number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }],
  })
  let n = 0
  const fact = () => written(owner, { logId: genesis.logId, domain: 'app', at: now() + n++, commands: [{ topic: 't', command: 'c', input: { n } }] })
  const submit = () => service.submitEntry(genesis.logId, { domain: 'app', ...fact() })
  return { submit, genesis, service }
}

describe('batch-signed writes', () => {
  it('the writes of one turn share one signature; each fact verifies alone; a lone write, or one after an await, is signed plainly', async () => {
    let ms = 100_000
    const now = () => ms
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const list: DomainProgram = { hash: 'b'.repeat(64), reduce: (state, _command, input) => ({ state: [...(state as number[]), input as number] }) }
    const store = new MemoryBytesStore()
    const open = (s = new MemoryBytesStore()) => new LogSession({ host: service, now, domains: genesis.domains, logId: genesis.logId, identity: owner, programs: [list], store: s,
      initialBindings: [{ domain: 'notes', topic: 'notes', programHash: list.hash, initialState: [] }] })
    const author = open(store)
    const append = (n: number) => author.authorCommand({ domain: 'notes', topic: 'notes', command: 'append', input: n })
    const sent = (writes: readonly { readonly factId: string }[]) => writes.map(w => held(author, 'notes', w.factId)!)
    const signs = () => perfCounters()['mldsa65.sign:chronolog/entries/v2'] ?? 0
    const s0 = signs()
    const burst = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map(append))
    expect(signs() - s0).toBe(1)
    const proofs = sent(burst).map(e => decodeAnyEntry(e.entry).seal)
    expect(proofs.map(p => [p.together?.count, p.together?.index])).toEqual(burst.map((_, i) => [8, i]))
    expect(new Set(proofs.map(p => p.signatures[0]!.join())).size).toBe(1)
    // Alone, from its own bytes
    for (const w of sent(burst)) expect(checkedEntry(genesis, genesis.domains.find(d => d.domain === 'notes')!, w.entry, w.keys)).not.toBeNull()
    // A lone write; then two writes with an await between them: never held back for a batch
    const pending = append(9)
    // Signed within this turn's microtasks: no timer, no wait for more writes
    await Promise.resolve()
    await Promise.resolve()
    expect(signs() - s0).toBe(2)
    const lone = await pending
    ms += 1
    const first = append(10)
    await first
    const second = await append(11)
    for (const w of sent([lone, await first, second])) expect(decodeAnyEntry(w.entry).seal.together).toBeUndefined()
    expect(signs() - s0).toBe(4)
    await author.syncWithHost()
    const written = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    expect(author.getEngine('notes').getTopicState('notes')).toEqual(written)
    // A cold reader verifies the burst's root once; a reopened store folds alike
    const verifies = () => perfCounters()['mldsa65.verify:chronolog/entries/v2'] ?? 0
    const memo = () => perfCounters()['mldsa65.memo:chronolog/entries/v2'] ?? 0
    const reader = open()
    await reader.syncWithHost()
    expect(reader.getEngine('notes').getTopicState('notes')).toEqual(written)
    expect(verifies() + memo()).toBeGreaterThanOrEqual(8)
    await author.close()
    const reopened = open(store)
    await reopened.syncWithHost()
    expect(reopened.getEngine('notes').getTopicState('notes')).toEqual(written)
    expect((await service.pullAfter(genesis.logId, 'notes', '')).entries.map(e => e.id)).toEqual(expect.arrayContaining(burst.map(w => w.factId)))
  })
})

describe('service batching', () => {
  it('stores each concurrent submission even when the service clock does not move', async () => {
    const ms = 100_000
    const { submit, genesis, service } = await openLog(() => ms)
    const stored = (await Promise.all([submit(), submit(), submit()])).map(result => {
      if (!result.ok) throw new Error(result.code)
      expect(result.entry).toMatchObject({ domain: 'app', label: 'public', factId: expect.any(String), authorTime: expect.any(Number) })
      expect(result.entry).not.toHaveProperty('receipt')
      return result.entry
    })
    expect(new Set(stored.map(e => e.id)).size).toBe(3)
    const pulled = await service.pullAfter(genesis.logId, 'app', '')
    expect(new Set(pulled.entries.map(e => e.id))).toEqual(new Set(stored.map(e => e.id)))
    expect(await submit()).toMatchObject({ ok: true, entry: { domain: 'app' } })
  })

  it('folds an offline author\'s writes in the order written, on the author and a cold reader, though the clock does not move (chronolog-os chaos seed 7)', async () => {
    // Regression (886c145c, a notary-era fix): an offline queue went out as one batch whose facts
    // tied on time, and the tie broke by fact id, so a write and a later delete could fold as
    // delete-then-write. Facts now fold by author time, and a session dates each write after its
    // last one (log-session.ts #authorNow), so one millisecond still keeps the written order.
    const ms = 100_000
    const now = () => ms
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const list: DomainProgram = { hash: 'b'.repeat(64), reduce: (state, _command, input) => ({ state: [...(state as number[]), input as number] }) }
    const open = () => new LogSession({ host: service, now, domains: genesis.domains, logId: genesis.logId, identity: owner, programs: [list],
      initialBindings: [{ domain: 'notes', topic: 'notes', programHash: list.hash, initialState: [] }] })
    const author = open()
    const written = [1, 2, 3, 4, 5, 6, 7, 8]
    for (const n of written) await author.authorCommand({ domain: 'notes', topic: 'notes', command: 'append', input: n })
    await author.syncWithHost()
    // A later push in the same millisecond still comes after it
    await author.authorCommand({ domain: 'notes', topic: 'notes', command: 'append', input: 9 })
    await author.syncWithHost()
    expect(author.getEngine('notes').getTopicState('notes'), 'the author folds in written order').toEqual([...written, 9])
    const reader = open()
    await reader.syncWithHost()
    expect(reader.getEngine('notes').getTopicState('notes'), 'a cold reader folds in written order').toEqual([...written, 9])
    const times = (await service.pullAfter(genesis.logId, 'notes', '')).entries.map(e => e.at)
    expect(new Set(times).size, 'each write has its own author time').toBe(times.length)
  })
})
