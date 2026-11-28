import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const COUNTER = `
export default {
  reduce(state, tx) {
    const s = state || { n: 0, log: [] };
    return { ok: true, state: { n: s.n + 1, log: [...s.log, tx.payload.v] } };
  },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

describe('warm open of a private log', () => {
  it('leaves the envelopes the local cache folded encrypted, and loads them when a late earlier op needs a replay', async () => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: null } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = async (store: BytesStore, who: typeof a): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
      })
      closes.push(() => session.close())
      return session
    }
    const write = async (s: ApplicationSession, v: number, ts: number, operationId?: string) => {
      const op = await s.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v } }], authorTimestampMs: BigInt(ts), ...(operationId === undefined ? {} : { operationId }) })
      expect((await op.materialized()).outcome).toBe('accepted')
      return op
    }

    // A authors ten ops (own, still local-pending) and B two; A holds all twelve.
    const storeA = new MemoryBytesStore()
    const sa = await open(storeA, a)
    const first = await write(sa, 0, 1_000, 'a-first')
    for (let i = 1; i < 10; i++) await write(sa, i, 1_000 + 10 * i)
    const sb = await open(new MemoryBytesStore(), b)
    await sb.mergeFacts(await sa.exportFacts())
    const peerOp = await write(sb, 100, 1_200)
    await write(sb, 101, 1_210)
    await sa.mergeFacts(await sb.exportFacts())
    const digest = sa.revision().digest
    await sa.flushMaterializedCache()
    await sa.close()

    // Warm open: the same revision without decrypting a single envelope.
    resetPerfCounters()
    const reopened = await open(storeA, a)
    expect(reopened.revision().digest).toBe(digest)
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBe(0)
    expect((await reopened.query('counter')).value).toMatchObject({ n: 12 })
    // Own-op idempotency survives without the op being decoded.
    const again = await reopened.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v: 0 } }], operationId: 'a-first' })
    expect(again.id).toBe(first.id)
    expect(reopened.inspectOperation(first.id).materialized?.outcome).toBe('accepted')
    // Deferral is invisible: held ops are stored, found by op id and (own) operation id, and keep
    // their author, time and operation id, own ops (plaintext held) and peers' ops alike.
    const own = reopened.inspectOperation('a-first')
    expect(own).toMatchObject({ opId: first.id, operationId: 'a-first', stored: true, author: a.identity.publicKey, authorTimestampMs: '1000', pending: null })
    expect(own.materialized?.outcome).toBe('accepted')
    expect(reopened.operations.get('a-first')?.id).toBe(first.id)
    expect((await reopened.operations.retry('a-first')).id).toBe(first.id)
    const peer = reopened.inspectOperation(peerOp.id)
    expect(peer).toMatchObject({ opId: peerOp.id, operationId: peerOp.operationId, stored: true, author: b.identity.publicKey, authorTimestampMs: '1200', visibility: 'encrypted', pending: null })
    expect(reopened.operations.get(peerOp.id)?.operationId).toBe(peerOp.operationId)
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBe(0)

    // An op that sorts before folded history forces a replay: the deferred ops load then.
    await write(sb, 50, 1_055)
    await reopened.mergeFacts(await sb.exportFacts())
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBeGreaterThan(0)
    const reference = await open(new MemoryBytesStore(), b)
    await reference.mergeFacts(await sb.exportFacts())
    await reference.mergeFacts(await reopened.exportFacts())
    expect(reopened.revision().stateRoot).toBe(reference.revision().stateRoot)
    expect(reopened.revision().digest).toBe(reference.revision().digest)
    expect((await reopened.query('counter')).value).toEqual((await reference.query('counter')).value)
    expect(((await reopened.query('counter')).value as { log: number[] }).log).toEqual([0, 1, 2, 3, 4, 5, 50, 6, 7, 8, 9, 100, 101])
  })
})
