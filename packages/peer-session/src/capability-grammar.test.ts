import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

/** Records what `ctx.can` answers for each capability string, in the reducer. */
const PROBE = `
export default {
  reduce(state, tx, ctx) {
    const caps = tx.payload.caps;
    const out = {};
    for (const cap of caps) out[cap] = ctx.can(cap);
    // The removed object form never grants a scope.
    out.legacy = ctx.can('scope', tx.author, { scope: 'ops' });
    return { ok: true, state: out };
  },
  query(state) { return state; },
};
`

describe('one capability grammar for reducers, SQL, sessions and $admission', () => {
  it("answers 'scope:<name>' and role names identically in ctx.can, chronolog_can, session.can and { kind: 'can' }", async () => {
    const [admin, alice] = await Promise.all([1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: alice!.identity.publicKey, wrapKey: alice!.wrapKey.publicKey, reader: true, writer: true, scopes: ['ops'] }],
      privateLog: false,
      imports: { 'app/probe': PROBE },
      topics: { probe: { module: 'app/probe' }, db: { module: 'chronolog/sql' } },
    })
    const open = async (device: NonNullable<typeof admin>): Promise<ApplicationSession> => {
      const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => session.close())
      return session
    }
    const sAlice = await open(alice!)
    const caps = ['writer', 'reader', 'administrator', 'scope:ops', 'scope:billing']
    const expected = { writer: true, reader: true, administrator: false, 'scope:ops': true, 'scope:billing': false }

    const probe = await sAlice.submit({ awaitMaterialized: true, updates: [{ topic: 'probe', input: { caps } }] })
    expect((await probe.materialized()).outcome).toBe('accepted')
    expect(sAlice.topic('probe')).toEqual({ ...expected, legacy: false })

    for (const cap of caps) {
      expect(await sAlice.can(cap), cap).toBe(expected[cap as keyof typeof expected])
      expect((await sAlice.query('$admission', { kind: 'can', capability: cap, actor: alice!.identity.publicKey })).value, cap).toBe(expected[cap as keyof typeof expected])
    }
    // The removed `{ capability: 'scope', scope }` query form grants nothing.
    expect((await sAlice.query('$admission', { kind: 'can', capability: 'scope', scope: 'ops', actor: alice!.identity.publicKey })).value).toBe(false)

    const sql = async (cap: string): Promise<string | undefined> => {
      const op = await sAlice.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'db', input: { command: 'exec', arguments: { sql: 'SELECT 1', preconditions: [{ sql: `SELECT chronolog_can('${cap}')`, expect: { firstValue: 1 } }] } } }],
      })
      const res = await op.materialized()
      return res.outcome === 'accepted' ? 'granted' : res.rejectionCode ?? 'rejected'
    }
    for (const cap of caps) expect(await sql(cap) === 'granted', cap).toBe(expected[cap as keyof typeof expected])
  })
})
