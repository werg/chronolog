/**
 * Main-kernel suffix folding at the session level (OpenApplicationSessionOptions.fold): reads
 * across the folded frontier (events, outcomes, own-op inspect/get/retry) are unchanged, a warm
 * open restores the archive from CAS pages, and a late op that sorts before folded history
 * replays every op to the same revision as an unfolded replica.
 */
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { evaluateDerivation, loadOutcomeArchive, QuickJsSandbox } from '@chronolog/materializer'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { inspectBranch } from './branches.js'
import { openSnapshotBundle } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'
import type { ApplicationEvent } from './session-types.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    const p = tx.payload.arguments;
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

      // Local folding must not enter the portable result: the exact signed prefix, guard roots
      // and output agree with a replica that never folded. Recipes may declare different CAS
      // dependencies when one uses retained execution nodes and the other derives them afresh.
      const checkpoint = await session.checkpoint()
      const full = await reference.checkpoint()
      expect(checkpoint.opIds).toHaveLength(80)
      expect(checkpoint.opIds).toContain(first.id)
      expect(checkpoint.derivation.outputRef).toBe(full.derivation.outputRef)
      expect(checkpoint.historyRef).toBe(full.historyRef)
      expect(checkpoint.snapshot).toEqual(full.snapshot)
      const sandbox = new QuickJsSandbox()
      try {
        for (const [replica, computation] of [[session, checkpoint], [reference, full]] as const) {
          const evaluated = await evaluateDerivation({
            drvRefOrHash: computation.derivation.drvRef, cas: replica.cas, sandbox,
            partition: privateLog ? 'private' : 'public', skipMemo: true,
          })
          expect(evaluated.outputRef).toBe(computation.derivation.outputRef)
        }
      } finally { sandbox.dispose() }
      const fork = await session.fork({ topics: ['kv'] })
      expect(inspectBranch(fork.genesis).sourceCheckpoint).toEqual({ historyRef: checkpoint.historyRef, derivation: checkpoint.derivation })
      const child = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: a.identity, managedWrapKey: a.wrap }),
        genesis: fork.genesisBytes, casNodes: fork.casNodes,
        ...(fork.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, fork.epoch0Key]]) }),
      })
      try {
        expect(child.topic('kv')).toEqual(session.topic('kv'))
        expect(await child.opOutcome(first.id)).toBe('accepted')
        expect(await child.topicLastOpId('kv')).toBe(await session.topicLastOpId('kv'))
        const guarded = await child.submit({ updates: [{ topic: 'kv', input: { command: 'set', arguments: { key: 'guarded', value: true } } }], assumptions: { checks: [
          { kind: 'op_accepted', opId: first.id }, { kind: 'topic_revision', topic: 'kv', lastOpId: await session.topicLastOpId('kv') },
        ] } })
        expect((await guarded.materialized()).outcome).toBe('accepted')
      } finally { await child.close() }

      // The first op is folded: still inspectable, gettable and retryable by operation id.
      const inspected = await session.inspectOperation('first-op')
      expect(inspected).toMatchObject({ opId: first.id, stored: true, materialized: { outcome: 'accepted' } })
      expect((await session.operations.get('first-op'))?.id).toBe(first.id)
      expect((await session.operations.retry('first-op')).id).toBe(first.id)
      expect((await session.queryAsOf('kv', null, { opId: first.id })).value).toBe(1)

      await session.flushMaterializedCache()
      await session.close()
      const warm = await open(store, a, FOLD)
      expect(await reads(warm)).toEqual(expected)
      // Restored from the sealed cache and its archive pages, not replayed.
      expect(warm.materializedCacheHits).toBe(1)
      expect(await warm.inspectOperation('first-op')).toMatchObject({ opId: first.id, stored: true, materialized: { outcome: 'accepted' } })
      expect((await warm.operations.get('first-op'))?.id).toBe(first.id)
      const restoredCheckpoint = await warm.checkpoint()
      expect(restoredCheckpoint.derivation.outputRef).toBe(full.derivation.outputRef)
      expect(restoredCheckpoint.historyRef).toBe(full.historyRef)
      expect((await warm.queryAsOf('kv', null, { opId: first.id })).value).toBe(1)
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

  it.each([false, true])('keeps followed operation IDs in their source namespace after a folded warm open (private=%s)', async privateLog => {
    const { a, open } = await fixture(privateLog)
    const parent = await open(new MemoryBytesStore(), a, FOLD)
    await (await parent.command('set', { key: 'base', value: 1 }, { authorTimestampMs: 1000n })).materialized()
    const fork = await parent.fork({ topics: ['kv'], mode: 'open', authorTimestampMs: 2000n })
    const store = new MemoryBytesStore()
    const openChild = async (): Promise<ApplicationSession> => createApplicationSession({
      device: await openApplicationDevice({ store, create: true, managedSigner: a.identity, managedWrapKey: a.wrap }),
      genesis: fork.genesisBytes, casNodes: fork.casNodes, fold: { ...FOLD, pack: 1 },
      ...(fork.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, fork.epoch0Key]]) }),
    })
    const child = await openChild()
    const followed = await parent.command('set', { key: 'parent', value: 2 }, { operationId: 'same-local-name', authorTimestampMs: 3000n })
    await followed.materialized()
    await child.followOperations(await parent.exportBranchOperations({ opIds: [followed.id] }))
    expect(await child.opOutcome(followed.id)).toBe('accepted')
    expect(await child.operations.get('same-local-name')).toBeNull()
    for (let i = 0; i < 35; i++) await (await child.command('set', { key: 'child', value: i }, { authorTimestampMs: BigInt(4000 + i) })).materialized()
    await child.flushMaterializedCache()
    const persisted = await store.get(`v2/${child.logId}/materialized-cache`)
    expect(persisted).not.toBeNull()
    const cached = await openSnapshotBundle(persisted!, child.logId, privateLog, () => undefined, { ownStore: true })
    expect(cached).not.toBeNull()
    expect(cached!.cache.archivedCount).toBeGreaterThan(0)
    if (privateLog) expect(await store.get(`v2/${child.logId}/fact-packs`)).not.toBeNull()
    expect(await loadOutcomeArchive(child.cas, cached!.cache)).not.toBeNull()
    await child.close()
    const warm = await openChild()
    try {
      expect(warm.materializedCacheHits).toBe(1)
      expect(await warm.opOutcome(followed.id)).toBe('accepted')
      expect(await warm.operations.get('same-local-name')).toBeNull()
      if (privateLog) {
        const checkpoint = await warm.checkpoint()
        expect(checkpoint.opIds).toHaveLength(36)
        expect(checkpoint.opIds).toContain(followed.id)
        const next = await warm.fork({ topics: ['kv'] })
        expect(inspectBranch(next.genesis).sourceCheckpoint?.historyRef).toBe(checkpoint.historyRef)
        expect(await warm.opOutcome(followed.id)).toBe('accepted')
      }
      const local = await warm.command('set', { key: 'local', value: 3 }, { operationId: 'same-local-name', authorTimestampMs: 5000n })
      expect((await local.materialized()).outcome).toBe('accepted')
      expect(local.id).not.toBe(followed.id)
      expect((await warm.operations.retry('same-local-name')).id).toBe(local.id)
    } finally { await warm.close(); await parent.close() }
  })
})
