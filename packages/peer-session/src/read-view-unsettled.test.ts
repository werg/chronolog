import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

/** Each op spins long enough that a pass is still running when the next read arrives. */
const SLOW = `export default { reduce(state, tx) { let n = 0; for (let i = 0; i < 6000000; i++) n += i & 1; return { ok: true, state: (typeof state === 'number' ? state : 0) + 1 }; } };`

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const s of sessions.splice(0)) await s.close() })

describe('readView({ settled: false })', () => {
  it('captures the last committed revision without waiting for an in-flight materialization', async () => {
    const id = await createSigningIdentity()
    const created = await createLogGenesis({
      creator: { publicKey: id.publicKey },
      privateLog: false,
      fuel: 'trusted',
      imports: { '@app/slow': SLOW },
      topics: { count: { module: '@app/slow', initialState: 0 } },
    })
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: id })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    sessions.push(session)
    await session.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'count', input: 1 }] })
    const settledBefore = await session.readView()
    const before = settledBefore.revision
    settledBefore.release()

    for (let i = 0; i < 3; i++) await session.submit({ visibility: 'public', updates: [{ topic: 'count', input: 1 }] })
    const started = performance.now()
    const quick = await session.readView({ settled: false })
    const quickMs = performance.now() - started
    // Not every queued op is folded yet, and the view reads exactly its committed revision.
    const quickCount = 1 + quick.revision.orderLength - before.orderLength
    expect(quick.revision.orderLength).toBeLessThan(before.orderLength + 3)
    expect(quick.topic('count')).toBe(quickCount)

    const settled = await session.readView()
    expect(performance.now() - started).toBeGreaterThan(quickMs)
    expect(quickMs).toBeLessThan(50)
    expect(settled.revision.orderLength).toBe(before.orderLength + 3)
    expect(settled.topic('count')).toBe(4)
    // The unsettled view stays consistent with its own revision after the pass committed.
    expect(quick.topic('count')).toBe(quickCount)
    quick.release()
    settled.release()
  }, 60_000)
})
