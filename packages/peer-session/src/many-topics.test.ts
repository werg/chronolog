import { describe, expect, it } from 'vitest'
import { perfCounters } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

const visited = (): number => perfCounters()['kernel.shared-map.visited'] ?? 0
const sum: DomainProgram = {
  hash: 'c'.repeat(64),
  parallel: true,
  reduce: (state, _command, input) => ({ state: { n: (state as { n: number }).n + (input as number) } }),
}

/** What a session goes through of its topics for each thing it does, in a domain with `many` of them. */
async function touched(many: number): Promise<Record<string, number>> {
  const clock = { ms: Date.now() }, now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now }), owner = createLogIdentity()
  const genesis = await createLog(service, { creator: owner, creatorAccountId: 'acct:owner', domains: [{ domain: 'app', isDefaultDomain: true, topics: ['account/000000'] }] })
  const topic = (i: number) => `account/${String(i).padStart(6, '0')}`
  const session = await LogSession.open({
    logId: genesis.logId, identity: owner, host: service, now, domains: genesis.domains, programs: [sum], store: new MemoryBytesStore(),
    initialBindings: Array.from({ length: many }, (_, i) => ({ domain: 'app', topic: topic(i), programHash: sum.hash, initialState: { n: 0 } })),
  })
  const out: Record<string, number> = {}
  const measure = async (name: string, run: () => unknown) => { const before = visited(); await run(); out[name] = visited() - before }
  const write = async (i: number) => {
    clock.ms += 10
    const { factId } = await session.authorCommand({ domain: 'app', topic: topic(i), command: 'add', input: 1 })
    expect(session.getEngine('app').getOutcome(factId, 0)?.status).toBe('accepted')
  }
  try {
    await session.syncWithHost()
    await write(1)
    session.captureSnapshot()
    await measure('a write', () => write(many / 2))
    await measure('its sync', () => session.syncWithHost())
    await measure('the state root', () => session.computeStateRoot())
    await measure('a snapshot', () => {
      const snapshot = session.captureSnapshot(), app = snapshot.domains.get('app')!
      expect([snapshot.domainOf(topic(many / 2)), app.states.get(topic(many / 2)), app.states.size]).toEqual(['app', { n: 1 }, many])
      expect(app.topicRoots.size).toBe(many)
    })
    return out
  } finally { await session.close() }
}

describe('many topics', () => {
  it('nothing a session does for one write goes through the others', async () => {
    const few = await touched(100)
    expect(await touched(10_000)).toEqual(few)
    for (const [name, count] of Object.entries(few)) expect(count, name).toBeLessThan(20)
  }, 120_000)
})
