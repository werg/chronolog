import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

// Each op burns a few milliseconds of deterministic work.
const SLOW = `
export default {
  reduce(state, tx) {
    let s = 0; for (let i = 0; i < 400000; i++) s = (s + i) % 9973;
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = s;
    return { ok: true, state: next };
  },
  query(state) { return Object.keys(state || {}).length; },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

describe('replay yields to the event loop', () => {
  it('lets a concurrent timer fire during a long merge, with identical outcomes', async () => {
    const identity = await createSigningIdentity()
    const pair = await createWrapKeyPair()
    const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
    const created = await createLogGenesis({
      creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/slow': SLOW },
      topics: { slow: { module: 'app/slow', initialState: {} } },
    })
    const open = async (): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: identity, managedWrapKey: wrap }),
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
      })
      closes.push(() => session.close())
      return session
    }
    const source = await open()
    for (let i = 0; i < 40; i++) {
      await (await source.submit({ updates: [{ topic: 'slow', input: { key: `k${i}` } }], authorTimestampMs: BigInt(1_000 + i) })).materialized()
    }
    const facts = await source.exportFacts()

    const replica = await open()
    let fired = 0, mergedAt = -1
    const started = performance.now()
    const timer = setInterval(() => { fired++ }, 5)
    try {
      const merging = replica.mergeFacts({ ...facts, casNodes: [], retentions: [] }).then(() => { mergedAt = fired })
      await merging
    } finally {
      clearInterval(timer)
    }
    const elapsed = performance.now() - started
    // A replay this long (well over one 20 ms slice) let the interval run while it was in progress.
    expect(elapsed).toBeGreaterThan(60)
    expect(mergedAt).toBeGreaterThan(1)
    expect(replica.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(await replica.query('slow')).toMatchObject({ value: 40 })
  })
})
