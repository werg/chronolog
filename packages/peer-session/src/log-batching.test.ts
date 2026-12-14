import { MemoryBytesStore } from '@chronolog/records'
import { signFact, type DomainProgram } from '@chronolog/kernel'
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
  const fact = () => signFact({ v: 1, author: owner.publicKey, authorTime: now() + n++, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 't', command: 'c', input: { n } }] }, owner.signingSeed)
  const submit = () => service.submitEntry(genesis.logId, { domain: 'app', publicFact: fact() })
  return { submit, genesis, service }
}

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
    expect(new Set(stored.map(e => e.factId)).size).toBe(3)
    const pulled = await service.pullAfter(genesis.logId, 'app', '')
    expect(new Set(pulled.entries.map(e => e.factId))).toEqual(new Set(stored.map(e => e.factId)))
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
    const times = (await service.pullAfter(genesis.logId, 'notes', '')).entries.map(e => e.authorTime)
    expect(new Set(times).size, 'each write has its own author time').toBe(times.length)
  })
})
