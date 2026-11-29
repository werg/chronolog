/**
 * A bundle trusted without replay (`snapshotTrust: 'administrators'`) must never lose the ops it
 * covers: not when an op sorting before its frontier arrives before the covered ops (the frontier
 * cannot be rewound, so the replica replays what it holds), not when the covered ops arrive after
 * the adoption, and not in a view over events: a restored frontier has no events for the ops it
 * covers, so once they are held the background replay must become the main kernel (Tendriller
 * chaos seed 7: an events-backed notes page lacked every pre-snapshot note while 'trusted').
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { encodeSnapshotBundle, openSnapshotBundle } from './snapshot-codec.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts } from './fact-packs.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = tx.payload.value;
    return { ok: true, state: next, events: [{ topic: 'kv.set', payload: tx.payload }] };
  },
  query(state, input) { return input && input.key ? (state || {})[input.key] ?? null : null; },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const device = (store = new MemoryBytesStore()): Promise<ApplicationDevice> => openApplicationDevice({ store, create: true })
const memberOf = (d: ApplicationDevice, administrator: boolean) => ({
  publicKey: d.identity.publicKey, wrapKey: d.wrapKey.publicKey, pqWrapKey: d.pqWrapKey!.publicKey, reader: true, writer: true, administrator,
})

/** Admin `a`, writers `b` and `c` (the fresh device), on a page that trusts administrators' bundles. */
async function fixture(privateLog: boolean, cStore = new MemoryBytesStore(), fold?: { high: number; keep: number; checkpoint: number; pack: number }) {
  const [a, b, c] = await Promise.all([device(), device(), device(cStore)])
  const created = await createLogGenesis({
    creator: memberOf(a, true),
    members: [memberOf(b, false), memberOf(c, false)],
    privateLog,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} } },
    snapshotTrust: 'administrators',
  })
  const open = async (dev: ApplicationDevice): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(privateLog ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
      ...(fold === undefined ? {} : { fold }),
    })
    closes.push(() => session.close())
    return session
  }
  /** Open `c` on its own store again (a reload). */
  const reopen = async (store: MemoryBytesStore): Promise<ApplicationSession> => open(await openApplicationDevice({ store, create: true }))
  return { a, b, c, open, reopen, epochKey: created.epoch0Key! }
}

const eventKeys = async (s: ApplicationSession): Promise<string[]> => {
  const view = await s.readView()
  try {
    const batch = view.readEvents({ topics: ['kv.set'], limit: 128 })
    return batch.events.map(e => String((e.payload as { key: string }).key)).sort()
  } finally { view.release() }
}

/** Admin `a` writes ten ops (n0..n9); its bundle of them and their facts. */
async function adminHistory(admin: ApplicationSession) {
  for (let i = 0; i < 10; i++) await (await admin.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i * 10) })).materialized()
  return { covered: await admin.exportFacts(), bundle: (await admin.exportMaterializedSnapshot())! }
}
const tenKeys = Array.from({ length: 10 }, (_, i) => `n${i}`)

const value = async (s: ApplicationSession, key: string): Promise<unknown> => (await s.query('kv', { key })).value ?? null

for (const privateLog of [false, true]) {
  describe(`trusted admin bundle keeps its covered ops (${privateLog ? 'private' : 'public'} log)`, () => {
    it('an op sorting before the frontier arrives before the covered ops', async () => {
      const { a, b, c, open } = await fixture(privateLog)
      const admin = await open(a)
      for (let i = 0; i < 10; i++) await (await admin.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i * 10) })).materialized()
      const covered = await admin.exportFacts()
      const bundle = (await admin.exportMaterializedSnapshot())!
      expect(bundle).not.toBeNull()

      // A concurrent writer's op dated inside the frontier, not covered by the bundle.
      const writer = await open(b)
      await (await writer.command('set', { key: 'late', value: 'L' }, { authorTimestampMs: 1_045n })).materialized()
      const late = await writer.exportFacts()

      const fresh = await open(c)
      expect(await fresh.importMaterializedSnapshot(bundle)).toBe(true)
      expect(fresh.status.snapshot).toBe('trusted')
      await fresh.mergeFacts({ ...late, casNodes: [], retentions: [] })
      await fresh.mergeFacts({ ...covered, casNodes: [], retentions: [] })
      await (await fresh.command('set', { key: 'after', value: 'A' }, { authorTimestampMs: 5_000n })).materialized()
      for (let i = 0; i < 10; i++) expect(await value(fresh, `n${i}`)).toBe(i)
      expect(await value(fresh, 'late')).toBe('L')
    })

    it('covered ops merged after a trusted adoption are not lost', async () => {
      const { a, c, open } = await fixture(privateLog)
      const admin = await open(a)
      for (let i = 0; i < 10; i++) await (await admin.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i * 10) })).materialized()
      const covered = await admin.exportFacts()
      const bundle = (await admin.exportMaterializedSnapshot())!
      const fresh = await open(c)
      expect(await fresh.importMaterializedSnapshot(bundle)).toBe(true)
      expect(fresh.status.snapshot).toBe('trusted')
      for (let i = 0; i < 10; i++) expect(await value(fresh, `n${i}`)).toBe(i)
      await fresh.mergeFacts({ ...covered, casNodes: [], retentions: [] })
      await (await fresh.command('set', { key: 'after', value: 'A' }, { authorTimestampMs: 5_000n })).materialized()
      for (let i = 0; i < 10; i++) expect(await value(fresh, `n${i}`)).toBe(i)
      // The background settlement may already have confirmed it ('none': nothing trusted is left).
      expect(['confirmed', 'none']).toContain(await fresh.auditSnapshot())
      expect(fresh.snapshotTrusted).toBe(false)
      expect(fresh.snapshotRejections).toEqual([])
    })
  })
}

describe('trusted admin bundle: event coverage and audit (private log)', () => {
  it('audits a covered prefix held only in cold journal packs once the remaining envelopes arrive', async () => {
    const store = new MemoryBytesStore()
    const { a, c, open, reopen } = await fixture(true, store, { high: 6, keep: 2, checkpoint: 2, pack: 2 })
    const admin = await open(a)
    for (let i = 0; i < 22; i++) await (await admin.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i * 10) })).materialized()
    const prefix = await admin.exportFacts(), first = await open(c)
    await first.mergeFacts({ ...prefix, encryptedEnvelopes: prefix.encryptedEnvelopes.slice(0, -1) })
    await first.mergeFacts({ ...prefix, encryptedEnvelopes: prefix.encryptedEnvelopes.slice(-1) })
    await first.flushMaterializedCache()
    const index = PackedFacts.decode((await store.get(`v2/${first.logId}/${FACT_PACKS_KEY}`))!)
    expect(index.size).toBeGreaterThan(0)
    for (const digest of index.sortedDigests()) expect(await store.get(`v2/${first.logId}/enc-env/${digest}`)).toBeNull()
    await first.close()
    const fresh = await reopen(store)
    expect(fresh.materializedCacheHits).toBeGreaterThan(0)

    for (let i = 22; i < 24; i++) await (await admin.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i * 10) })).materialized()
    expect(await fresh.importMaterializedSnapshot((await admin.exportMaterializedSnapshot())!)).toBe(true)
    expect(fresh.snapshotTrusted).toBe(true)
    expect(await fresh.exportMaterializedSnapshot()).toBeNull()
    const held = new Set(prefix.encryptedEnvelopes.map(bytes => Buffer.from(bytes).toString('hex')))
    const all = await admin.exportFacts(), suffix = all.encryptedEnvelopes.filter(bytes => !held.has(Buffer.from(bytes).toString('hex')))
    expect(suffix).toHaveLength(2)
    // Pause the first audit body read while the old main frontier drops refolded entries. The
    // verifier's captured loader remains valid, and promoting it must restore its complete inputs.
    const get = store.get.bind(store)
    let paused = false, resume!: () => void
    const resumed = new Promise<void>(resolve => { resume = resolve })
    store.get = async key => {
      if (!paused && key.startsWith(FACT_PACK_PREFIX)) { paused = true; await resumed }
      return get(key)
    }
    try {
      await fresh.mergeFacts({ ...all, encryptedEnvelopes: suffix, casNodes: [], retentions: [] })
      await expect.poll(() => paused).toBe(true)
      await fresh.flushMaterializedCache()
    } finally { resume() }
    await expect.poll(() => fresh.snapshotTrusted).toBe(false)
    expect(['confirmed', 'none']).toContain(await fresh.auditSnapshot())
    expect(fresh.snapshotRejections).toEqual([])
    expect(fresh.topic('kv')).toEqual(admin.topic('kv'))
    expect(fresh.revision().stateRoot).toBe(admin.revision().stateRoot)
    expect(fresh.revision().eventsFrom).toBe(0)
    expect(await eventKeys(fresh)).toEqual(Array.from({ length: 24 }, (_, i) => `n${i}`).sort())
  })

  it('a view over events sees every covered op once the covered envelopes are held', async () => {
    const { a, c, open } = await fixture(true)
    const admin = await open(a)
    const { covered, bundle } = await adminHistory(admin)
    const fresh = await open(c)
    expect(await fresh.importMaterializedSnapshot(bundle)).toBe(true)
    expect(fresh.status.snapshot).toBe('trusted')
    // Reads are served from the trusted state at once (no events for the covered ops yet).
    expect(await value(fresh, 'n3')).toBe(3)
    expect(fresh.revision().eventsFrom).toBe(10)
    await fresh.mergeFacts({ ...covered, casNodes: [], retentions: [] })
    await (await fresh.command('set', { key: 'after', value: 'A' }, { authorTimestampMs: 5_000n })).materialized()
    await expect.poll(() => fresh.status.snapshot ?? null).toBeNull()
    expect(fresh.revision().eventsFrom).toBe(0)
    expect(fresh.revision().stateRoot).not.toBe('')
    expect(await eventKeys(fresh)).toEqual([...tenKeys, 'after'].sort())
    expect(fresh.snapshotRejections).toEqual([])
  })

  it('the background replay of a trusted bundle detects a forgery (audit) and re-derives', async () => {
    const { a, b, c, open, epochKey } = await fixture(true)
    const admin = await open(a)
    const { covered } = await adminHistory(admin)
    // The administrator seals another history's state under the real frontier's coverage.
    const other = await open(b)
    for (let i = 0; i < 10; i++) await (await other.command('set', { key: `n${i}`, value: 999 }, { authorTimestampMs: BigInt(2_000 + i) })).materialized()
    const opened = (await openSnapshotBundle((await other.exportMaterializedSnapshot())!, admin.logId, true, epoch => (epoch === 0 ? epochKey : undefined)))!
    const real = (await openSnapshotBundle((await admin.exportMaterializedSnapshot())!, admin.logId, true, epoch => (epoch === 0 ? epochKey : undefined)))!
    const forged = await encodeSnapshotBundle({
      logId: admin.logId,
      cache: { ...opened.cache, frontierOpIds: real.cache.frontierOpIds, frontierMaxTimestampMs: real.cache.frontierMaxTimestampMs },
      casNodes: opened.casNodes,
      partitions: opened.header.partitions,
      envelopes: real.header.envelopes,
      evidence: [],
      sealer: a.identity,
      encryption: { epoch: 0, key: epochKey },
    })
    const fresh = await open(c)
    expect(await fresh.importMaterializedSnapshot(forged)).toBe(true)
    expect(fresh.status.snapshot).toBe('trusted')
    expect(await value(fresh, 'n1')).toBe(999)
    await fresh.mergeFacts({ ...covered, casNodes: [], retentions: [] })
    await expect.poll(() => fresh.snapshotRejections.length).toBe(1)
    expect(fresh.snapshotRejections[0]).toMatchObject({ kind: 'snapshot_rejected', sealer: a.identity.publicKey, reason: 'replay_mismatch', trusted: true })
    expect(fresh.status.snapshot).toBeUndefined()
    expect(fresh.revision().stateRoot).toBe(admin.revision().stateRoot)
    expect(await value(fresh, 'n1')).toBe(1)
    expect(await eventKeys(fresh)).toEqual(tenKeys)
    // Never adopted again.
    expect(await fresh.importMaterializedSnapshot(forged)).toBe(false)
  })

  it('a reload before the covered ops arrived re-stages the trusted bundle (never the local cache), so their events still come', async () => {
    const store = new MemoryBytesStore()
    const { a, c, open, reopen } = await fixture(true, store)
    const admin = await open(a)
    const { covered, bundle } = await adminHistory(admin)
    const first = await open(c)
    expect(await first.importMaterializedSnapshot(bundle)).toBe(true)
    await (await first.command('set', { key: 'after', value: 'A' }, { authorTimestampMs: 5_000n })).materialized()
    await first.close()
    const again = await reopen(store)
    expect(await value(again, 'n4')).toBe(4)
    await again.mergeFacts({ ...covered, casNodes: [], retentions: [] })
    await expect.poll(async () => (await eventKeys(again)).length, { timeout: 10_000 }).toBe(11)
    expect(again.revision().eventsFrom).toBe(0)
  })
})
