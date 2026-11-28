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
  })
})
