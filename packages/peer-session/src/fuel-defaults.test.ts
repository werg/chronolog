import { describe, expect, it } from 'vitest'
import { assertValidReducersConfig, type JsonValue } from '@chronolog/protocol'
import { createSigningIdentity } from '@chronolog/authority'
import { STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { resolveFuel } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'

const APP = `export default { reduce(state, tx) { return { ok: true, state: tx.payload }; } };`

describe('createLogGenesis fuel defaults', () => {
  it("'metered' (the default) writes no fuel policy at all", async () => {
    const creator = await createSigningIdentity()
    const g = await createLogGenesis({ creator: { publicKey: creator.publicKey }, imports: { '@app/x': APP }, topics: { x: { module: '@app/x' } } })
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
      expect(resolveFuel(cfg, cfg.topics[t]!, max)).toEqual({ mode: 'unmetered' })
    }
    expect(resolveFuel(cfg, cfg.topics.x!, max)).toEqual({ mode: 'unmetered' })
    expect(resolveFuel(cfg, cfg.topics.y!, max)).toEqual({ mode: 'metered', max })
    expect(cfg.topics.z!.fuel).toBeUndefined()
    expect(resolveFuel(cfg, cfg.topics.z!, max)).toEqual({ mode: 'metered', max })
  })
})
