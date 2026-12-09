import { MemoryBytesStore } from '@chronolog/records'
import { signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogService, createLog, createLogIdentity } from './log-session.js'

/**
 * The sequencer settles writes that wait together under one statement: concurrent submits (group
 * commit), and, with a batch window, every write within the window of the last statement.
 */
async function openLog(batchWindowMs: number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), batchWindowMs })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'], order: 'arrival' }],
  })
  let n = 0
  const fact = () => signFact({ v: 1, author: owner.publicKey, authorTime: Date.now() + n++, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 't', command: 'c', input: { n } }] }, owner.signingSeed)
  const submit = () => service.submitEntry(genesis.logId, { domain: 'app', publicFact: fact() })
  const height = (r: Awaited<ReturnType<typeof submit>>) => { if (!r.ok) throw new Error(r.code); return r.statement.height }
  return { service, submit, height }
}

describe('statement batching', () => {
  it('submits that arrive together share a statement; one alone is settled at once', async () => {
    const { submit, height } = await openLog(0)
    const together = await Promise.all([submit(), submit(), submit()])
    expect(new Set(together.map(height)).size).toBe(1)
    const alone = height(await submit())
    expect(alone).toBe(height(together[0]) + 1)
  })

  it('with a window, writes within the window of the last statement wait and share the next one', async () => {
    const WINDOW = 2000
    const { submit, height } = await openLog(WINDOW)
    const t0 = performance.now()
    const first = height(await submit())
    // A write after a quiet spell is not held back
    expect(performance.now() - t0).toBeLessThan(WINDOW / 2)
    const later = await Promise.all([submit(), new Promise(r => setTimeout(r, 50)).then(submit), new Promise(r => setTimeout(r, 100)).then(submit)])
    expect(new Set(later.map(height))).toEqual(new Set([first + 1]))
    expect(performance.now() - t0).toBeGreaterThanOrEqual(WINDOW - 10)
  })
})
