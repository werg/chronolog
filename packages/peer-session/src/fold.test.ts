/**
 * Main-kernel suffix folding at the session level (OpenApplicationSessionOptions.fold): reads
 * across the folded frontier (events, outcomes, own-op inspect/get/retry) are unchanged, a warm
 * open restores the archive from CAS pages, and a late op that sorts before folded history
 * replays every op to the same revision as an unfolded replica.
 */
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'
import type { ApplicationEvent } from './session-types.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    const p = tx.payload || {};
    next[p.key] = p.value;
    return { ok: true, state: next, events: [{ topic: 'kv.set', payload: { key: p.key, value: p.value } }] };
  },
  query(state) { return Object.keys(state || {}).length; },
};
`
const FOLD = { high: 24, keep: 8 }

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

async function fixture(privateLog: boolean) {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} } },
  })
  const epochKeys = created.epoch0Key === undefined ? undefined : new Map([[0, created.epoch0Key]])
  const open = async (store: MemoryBytesStore, m: typeof a, fold?: typeof FOLD): Promise<ApplicationSession> => createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
    genesis: created.genesisBytes, casNodes: created.casNodes, ...(epochKeys === undefined ? {} : { epochKeys }),
    ...(fold === undefined ? {} : { fold }),
  })
  return { a, b, open }
}

function allEvents(session: ApplicationSession): ApplicationEvent[] {
  const out: ApplicationEvent[] = []
  let cursor: string | undefined
  for (;;) {
    const page = session.readEvents({ limit: 16, ...(cursor === undefined ? {} : { cursor }) })
    out.push(...page.events)
    if (!page.hasMore) return out
    cursor = page.cursor
  }
}

const reads = async (s: ApplicationSession) => {
  const view = await s.readView()
  try {
    return { digest: s.revision().digest, eventsFrom: s.revision().eventsFrom, count: await view.query('kv'), events: allEvents(s).map(e => [e.opId, e.topic, e.payload]) }
  } finally { view.release() }
}

describe('folded frontier (session)', () => {
  for (const privateLog of [false, true]) {
    it(`reads across the frontier are unchanged, before and after a warm open (${privateLog ? 'private' : 'public'} log)`, async () => {
      const { a, open } = await fixture(privateLog)
      const store = new MemoryBytesStore()
      const session = await open(store, a, FOLD)
      const first = await session.command('set', { key: 'k0', value: 0 }, { authorTimestampMs: 1_000n, operationId: 'first-op' })
      await first.materialized()
      for (let i = 1; i < 80; i++) await (await session.command('set', { key: `k${i % 9}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
      const reference = await open(new MemoryBytesStore(), a, { high: 1_000_000, keep: 1_000_000 })
      await reference.mergeFacts(await session.exportFacts())
      const expected = await reads(reference)
      expect(expected.events).toHaveLength(80)
      expect(await reads(session)).toEqual(expected)

      // The first op is folded: still inspectable, gettable and retryable by operation id.
      const inspected = session.inspectOperation('first-op')
      expect(inspected).toMatchObject({ opId: first.id, stored: true, materialized: { outcome: 'accepted' } })
      expect(session.operations.get('first-op')?.id).toBe(first.id)
      expect((await session.operations.retry('first-op')).id).toBe(first.id)

      await session.flushMaterializedCache()
      await session.close()
      const warm = await open(store, a, FOLD)
      expect(await reads(warm)).toEqual(expected)
      // Restored from the sealed cache and its archive pages, not replayed.
      expect(warm.materializedCacheHits).toBe(1)
      expect(warm.inspectOperation('first-op')).toMatchObject({ opId: first.id, stored: true, materialized: { outcome: 'accepted' } })
      expect(warm.operations.get('first-op')?.id).toBe(first.id)
      // Writing after the warm open keeps both views in step.
      await (await warm.command('set', { key: 'z', value: 1 }, { authorTimestampMs: 5_000n })).materialized()
      await reference.mergeFacts(await warm.exportFacts())
      expect(await reads(warm)).toEqual(await reads(reference))
      await warm.close()
      await reference.close()
    })
  }

  it('a late op that sorts before folded history replays to the unfolded revision', async () => {
    const { a, b, open } = await fixture(true)
    const writer = await open(new MemoryBytesStore(), a, FOLD)
    for (let i = 0; i < 60; i++) await (await writer.command('set', { key: `k${i % 5}`, value: i }, { authorTimestampMs: BigInt(2_000 + i) })).materialized()
    // b wrote offline, earlier than all of a's ops.
    const offline = await open(new MemoryBytesStore(), b, FOLD)
    await (await offline.command('set', { key: 'early', value: 1 }, { authorTimestampMs: 1_500n })).materialized()
    await writer.mergeFacts(await offline.exportFacts())
    const reference = await open(new MemoryBytesStore(), a, { high: 1_000_000, keep: 1_000_000 })
    await reference.mergeFacts(await writer.exportFacts())
    expect(await reads(writer)).toEqual(await reads(reference))
    expect((await reads(writer)).events[0]![2]).toEqual({ key: 'early', value: 1 })
    for (const s of [writer, offline, reference]) await s.close()
  })
})
