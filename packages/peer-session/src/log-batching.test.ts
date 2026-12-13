import { MemoryBytesStore } from '@chronolog/records'
import { signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogService, createLog, createLogIdentity } from './log-session.js'

async function openLog(now: () => number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'] }],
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
})
