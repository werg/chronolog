import { describe, expect, it } from 'vitest'
import { createLogGenesis } from './index.js'
import { planReducerSync } from './reducer-sync.js'
import { createSigningIdentity } from './index.js'
import { computeCasHash } from '@chronolog/records'

const V1 = 'export default { reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } } } }'
const V2 = 'export default { reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + 2 } } } }'

describe('planReducerSync', () => {
  it('returns null for a log made from the same template and only the changes otherwise', async () => {
    const creator = await createSigningIdentity()
    const template = { imports: { 'app/main': V1 }, topics: { main: { module: 'app/main' } } }
    const created = await createLogGenesis({ creator: { publicKey: creator.publicKey, reader: true, writer: true, administrator: true }, privateLog: false, ...template })
    const current = created.genesis.initialTopics.$reducers as unknown as { imports: Record<string, string>; topics: Record<string, { module: string }> }
    const same = await planReducerSync({ current, ...template })
    expect(same.input).toBeNull()
    expect(same.casNodes).toEqual([])

    const next = await planReducerSync({ current, imports: { 'app/main': V2, 'app/extra': V1 }, topics: { main: { module: 'app/main' }, extra: { module: 'app/extra', config: { a: 1 } } } })
    expect(next.changedImports).toEqual(['app/extra', 'app/main'])
    expect(next.changedTopics).toEqual(['extra'])
    const v2Hash = computeCasHash(new TextEncoder().encode(V2))
    expect(next.input?.imports?.['app/main']).toBe(`cas:sha256-${v2Hash}`)
    // A source equal to one already pinned under another specifier is still carried for the new specifier.
    expect(next.casNodes.map(node => node.hash).sort()).toEqual([computeCasHash(new TextEncoder().encode(V1)), v2Hash].sort())
    // A changed binding config counts as a change; equal bindings never do.
    const config = await planReducerSync({ current, topics: { main: { module: 'app/main', config: { x: true } } } })
    expect(config.changedTopics).toEqual(['main'])
    expect(config.changedImports).toEqual([])
    expect(config.blockedBySeals).toEqual([])
  })

  it('diffs pinned standard modules and skips topics/imports blocked by $seals', async () => {
    const creator = await createSigningIdentity()
    const created = await createLogGenesis({
      creator: { publicKey: creator.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/main': V1, 'app/open': V1 },
      topics: { main: { module: 'app/main' }, open: { module: 'app/open' } },
    })
    const current = created.genesis.initialTopics.$reducers as unknown as {
      imports: Record<string, string>
      topics: Record<string, { module: string }>
    }

    // Current genesis already has latest standard modules -> no diff.
    const upToDate = await planReducerSync({ current, includeStandardModules: true })
    expect(upToDate.input).toBeNull()
    expect(upToDate.blockedBySeals).toEqual([])

    // Simulate a log pinned to older standard module hashes.
    const stale = {
      ...current,
      imports: {
        ...current.imports,
        'chronolog/admission': 'cas:sha256-' + '11'.repeat(32),
        'chronolog/groups': 'cas:sha256-' + '22'.repeat(32),
      },
    }
    const stdPlan = await planReducerSync({ current: stale, includeStandardModules: true })
    expect(stdPlan.changedImports).toEqual(['chronolog/admission', 'chronolog/groups'])
    expect(stdPlan.casNodes.length).toBe(2)

    // A pin on today's builtin-only admission permits unrelated standard-module changes.
    const sealedStdPlan = await planReducerSync({
      current: { ...stale, imports: { ...stale.imports, 'chronolog/admission': current.imports['chronolog/admission']! } },
      includeStandardModules: true,
      seals: { reducers: { $admission: true } },
    })
    expect(sealedStdPlan.changedImports).toEqual(['chronolog/groups'])
    expect(sealedStdPlan.blockedBySeals).toEqual([])

    const sealedBuiltinAlias = await planReducerSync({
      current,
      imports: { 'chronolog/admission': V2, 'app/open': V2 },
      seals: { reducers: { $admission: true } },
    })
    expect(sealedBuiltinAlias.changedImports).toEqual(['app/open'])
    expect(sealedBuiltinAlias.blockedBySeals).toEqual(['$admission'])

    // A sealed open-imports binding blocks the whole map and bindings that need those changes.
    const sealedAppPlan = await planReducerSync({
      current,
      imports: { 'app/main': V2, 'app/open': V2 },
      topics: {
        main: { module: 'app/main', config: { bumped: true } },
        open: { module: 'app/open', config: { bumped: true } },
      },
      seals: { reducers: { main: true } },
    })
    expect(sealedAppPlan.changedImports).toEqual([])
    expect(sealedAppPlan.changedTopics).toEqual([])
    expect(sealedAppPlan.blockedBySeals).toEqual(['main'])

    const direct = `cas:sha256-${computeCasHash(new TextEncoder().encode(V1))}`
    for (const closedImports of [false, true]) {
      const plan = await planReducerSync({
        current: { ...current, topics: { ...current.topics, main: { module: direct, closedImports } } },
        imports: { 'app/open': V2 },
        seals: { reducers: { main: true } },
      })
      expect(plan.changedImports).toEqual(closedImports ? ['app/open'] : [])
      expect(plan.blockedBySeals).toEqual(closedImports ? [] : ['main'])
    }
  })
})
