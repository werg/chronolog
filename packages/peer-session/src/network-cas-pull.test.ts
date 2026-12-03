import { afterEach, describe, expect, it } from 'vitest'
import { computeCasHash, MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import type { ApplicationSession } from './session.js'

const SLOW_SOURCE = `export default {
  reduce(state, tx) {
    const n = ((state && state.n) || 0) + (Number(tx.payload && tx.payload.add) || 1);
    return { ok: true, state: { n } };
  },
};
`

const closes: (() => Promise<void> | void)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await Promise.resolve(close()).catch(() => undefined) })

async function twoPrivateMembers(): Promise<{
  readonly admin: ApplicationSession
  readonly writer: ApplicationSession
  readonly connect: () => Promise<readonly [Awaited<ReturnType<ApplicationSession['connectPeer']>>, Awaited<ReturnType<ApplicationSession['connectPeer']>>]>
}> {
  const devAdmin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const devWriter = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: devAdmin.identity.publicKey, wrapKey: devAdmin.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
    members: [{ publicKey: devWriter.identity.publicKey, wrapKey: devWriter.wrapKey.publicKey, reader: true, writer: true }],
    privateLog: true,
    imports: { 'app/main': 'export default { reduce(s, tx) { return { ok: true, state: { v: tx.payload } } } }' },
    topics: { main: { module: 'app/main' } },
  })
  const epochKeys = new Map([[0, created.epoch0Key!]])
  const admin = await createApplicationSession({ device: devAdmin, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
  const writer = await createApplicationSession({ device: devWriter, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
  closes.push(() => admin.close(), () => writer.close())
  const connect = async () => {
    const [a, b] = createFramedPeerConnectionPair()
    const [la, lb] = await Promise.all([
      admin.connectPeer({ connection: a }),
      writer.connectPeer({ connection: b }),
    ])
    closes.push(() => la.close(), () => lb.close())
    return [la, lb] as const
  }
  return { admin, writer, connect }
}

describe('peer on-demand CAS pull over private links', () => {
  it('pulls a private CAS module from an already-connected peer when local authoring hits missingCasDependencies', async () => {
    const { admin, writer, connect } = await twoPrivateMembers()
    const [la, lb] = await connect()
    await Promise.all([la.synchronize(), lb.synchronize()])

    // Writer puts the module into its private CAS (as `updatePrivateReducers` does, even when its
    // own reducer op is rejected because writer is not an administrator).
    const hash = computeCasHash(new TextEncoder().encode(SLOW_SOURCE), [])
    const casUri = `cas:sha256-${hash}`
    const rejected = await writer.updatePrivateReducers({ imports: { '@chaos/slow': SLOW_SOURCE } })
    expect((await rejected.materialized()).outcome).toBe('rejected')

    // Admin binds the topic pointing at the CAS hash without holding the module bytes locally,
    // then immediately authors an encrypted op on that topic.
    const bind = await admin.submit({
      visibility: 'public',
      updates: [{ topic: '$reducers', input: { imports: { '@chaos/slow': casUri }, topics: { slow: { module: '@chaos/slow' } } } }],
    })
    expect((await bind.materialized()).outcome).toBe('accepted')

    const op = await admin.submit({ updates: [{ topic: 'slow', input: { add: 7 } }] })
    const outcome = await op.materialized({ timeoutMs: 10_000 })
    expect(outcome.outcome).toBe('accepted')
    expect(admin.topic('slow')).toEqual({ n: 7 })
    expect(admin.missingCasDependencies()).toEqual([])
  })

  it('re-requests a private CAS dependency after verifyMember() on reconnect instead of caching the pre-verify miss', async () => {
    const { admin, writer, connect } = await twoPrivateMembers()

    // Writer puts the module in private CAS; admin binds and authors while disconnected so admin
    // starts the new link ALREADY carrying a pending private CAS dependency.
    const hash = computeCasHash(new TextEncoder().encode(SLOW_SOURCE), [])
    const casUri = `cas:sha256-${hash}`
    const rejected = await writer.updatePrivateReducers({ imports: { '@chaos/slow': SLOW_SOURCE } })
    expect((await rejected.materialized()).outcome).toBe('rejected')

    const bind = await admin.submit({
      visibility: 'public',
      updates: [{ topic: '$reducers', input: { imports: { '@chaos/slow': casUri }, topics: { slow: { module: '@chaos/slow' } } } }],
    })
    expect((await bind.materialized()).outcome).toBe('accepted')

    const op = await admin.submit({ updates: [{ topic: 'slow', input: { add: 11 } }] })
    await expect.poll(() => admin.missingCasDependencies()).toContain(hash)

    // Now connect: pre-verify public CAS pull sees no public node, then post-verify private CAS
    // pull must ask again and resolve the dependency.
    const [la, lb] = await connect()
    await Promise.all([la.synchronize(), lb.synchronize()])
    const outcome = await op.materialized({ timeoutMs: 10_000 })
    expect(outcome.outcome).toBe('accepted')
    expect(admin.topic('slow')).toEqual({ n: 11 })
    expect(admin.missingCasDependencies()).toEqual([])
  })
})
