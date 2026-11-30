import { describe, expect, it } from 'vitest'
import { assertValidReducersConfig, type JsonValue } from '@chronolog/protocol'
import { createSigningIdentity } from '@chronolog/authority'
import { STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { resolveFuel } from '@chronolog/materializer'
import { perfCounters } from '@chronolog/canonical'
import { createLogGenesis } from './genesis.js'
import { sessionFixture } from './test-fixture.js'

const APP = `export default { reduce(state, tx) { return { ok: true, state: tx.payload }; } };`

describe('createLogGenesis fuel defaults', () => {
  it("'metered' (the default) writes no fuel policy at all", async () => {
    const creator = await createSigningIdentity()
    const g = await createLogGenesis({ creator: { publicKey: creator.publicKey }, fuel: 'metered', imports: { '@app/x': APP }, topics: { x: { module: '@app/x' } } })
    expect(Object.keys(g.genesis.initialTopics.$reducers as Record<string, JsonValue>).sort()).toEqual(['imports', 'runtime', 'topics'])
  })

  it("'trusted': std native/unmetered, the page's own code allowlisted, everything else metered", async () => {
    const creator = await createSigningIdentity()
    const g = await createLogGenesis({
      creator: { publicKey: creator.publicKey },
      fuel: 'trusted',
      imports: { '@app/x': APP },
      topics: {
        x: { module: '@app/x' },
        y: { module: '@app/x', fuel: 'inherit' },
        z: { module: `cas:sha256-${'9'.repeat(64)}` },
      },
    })
    const cfg = assertValidReducersConfig(g.genesis.initialTopics.$reducers)
    const own = cfg.imports['@app/x']!
    expect(cfg.fuelPolicy).toBe(1)
    expect(cfg.unmetered).toEqual([own])
    expect(cfg.unmetered).not.toContain(STANDARD_MODULE_IMPORTS['chronolog/admission'])
    const max = g.genesis.limits.maxFuel
    for (const t of ['$admission', '$keys', '$seals', '$publications', '$reducers']) {
      expect(cfg.topics[t]!.fuel).toEqual({ mode: 'unmetered' })
      expect(resolveFuel(cfg, cfg.topics[t]!, max, t)).toEqual({ mode: 'unmetered' })
    }
    expect(resolveFuel(cfg, cfg.topics.x!, max, 'x')).toEqual({ mode: 'unmetered' })
    expect(resolveFuel(cfg, cfg.topics.y!, max, 'y')).toEqual({ mode: 'metered', max })
    expect(cfg.topics.z!.fuel).toBeUndefined()
    expect(resolveFuel(cfg, cfg.topics.z!, max, 'z')).toEqual({ mode: 'metered', max })
  })
})

describe("a 'trusted' log in a session", () => {
  it('admits, writes and converges with std and own code unmetered', async () => {
    const f = await sessionFixture({ count: 2, fuel: 'trusted' })
    const a = await f.open(0)
    const b = await f.open(1)
    try {
      await a.submit({ visibility: 'encrypted', awaitMaterialized: true, updates: [{ topic: 'messages', input: 'hello' }] })
      await b.mergeFacts(await a.exportFacts())
      expect(a.status.stuck).toBeUndefined()
      // The std control calls ran as native jets.
      expect(perfCounters()['vm.native.call'] ?? 0).toBeGreaterThan(0)
      const read = async (s: typeof a) => JSON.stringify((await s.query('messages')).value)
      expect(await read(a)).toContain('hello')
      expect(await read(b)).toBe(await read(a))
      expect(b.revision().stateRoot).toBe(a.revision().stateRoot)
    } finally {
      await a.close(); await b.close()
    }
  })
})
