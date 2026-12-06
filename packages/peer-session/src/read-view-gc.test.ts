import { afterEach, expect, it, vi } from 'vitest'
import { TopicKernel } from '@chronolog/materializer'
import { MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => {
  vi.restoreAllMocks()
  for (const session of sessions.splice(0).reverse()) await session.close()
})

const SLOT = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state?.dbRoot ?? null);
    db.exec('CREATE TABLE IF NOT EXISTS slot (value TEXT NOT NULL)', [], { mode: 'admin' });
    if (db.query('SELECT value FROM slot').rows.length > 0) return { ok: false, code: 'slot_taken' };
    db.exec('INSERT INTO slot VALUES (?)', [tx.payload], { mode: 'admin' });
    return { ok: true, state: { dbRoot: db.commit() } };
  },
  query(state) { return openDb(state?.dbRoot ?? null).query('SELECT value FROM slot').rows; }
};
`

it.each([
  { privateLog: false, folded: false }, { privateLog: true, folded: false },
  { privateLog: false, folded: true }, { privateLog: true, folded: true },
])('pins captured SQL and execution roots through rewind and GC (private=$privateLog, folded=$folded)', async ({ privateLog, folded }) => {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
    privateLog,
    imports: { 'app/slot': SLOT },
    topics: { slot: { module: 'app/slot', initialState: null } },
  })
  const session = await createApplicationSession({
    device,
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    ...(folded ? { fold: { high: 24, keep: 8 } } : {}),
    ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
  })
  sessions.push(session)
  const visibility = privateLog ? 'encrypted' : 'public'
  const first = await session.submit({ visibility, operationId: 'first', authorTimestampMs: 100n, updates: [{ topic: 'slot', input: 'first' }] })
  expect((await first.materialized()).outcome).toBe('accepted')
  if (folded) {
    for (let i = 0; i < 35; i++) {
      const refused = await session.submit({ visibility, operationId: `occupied-${i}`, authorTimestampMs: BigInt(101 + i), updates: [{ topic: 'slot', input: 'occupied' }] })
      expect((await refused.materialized()).outcome).toBe('rejected')
    }
  }
  const query = vi.spyOn(TopicKernel.prototype, 'query')
  const captures = vi.spyOn(TopicKernel.prototype, 'captureReadView')
  const captured = await session.readView()
  const secondHolder = await session.readView()
  const sqlBranch = await session.forkSql('slot')
  try {
    expect(await captured.query('slot')).toEqual([['first']])
    const kernel = captures.mock.contexts.at(-1) as TopicKernel
    expect(kernel.archivedCount > 0).toBe(folded)
    const executionHash = parseCasRef(kernel.executionState[privateLog ? 'default' : 'public']!)
    const sqlRoot = parseCasRef((captured.topic('slot') as { readonly dbRoot: string }).dbRoot)

    // The earlier operation changes the first operation's outcome and replaces its SQL state,
    // execution descriptor and suffix snapshots. A folded frontier before its first rewind
    // checkpoint requires a replacement kernel, whose captured predecessor remains pinned.
    const earlier = await session.submit({ visibility, operationId: 'earlier', authorTimestampMs: 50n, updates: [{ topic: 'slot', input: 'earlier' }] })
    expect((await earlier.materialized()).outcome).toBe('accepted')
    expect((await session.query('slot')).value).toEqual([['earlier']])
    const current = query.mock.contexts.at(-1) as TopicKernel
    expect(current === kernel).toBe(!folded)
    expect(await session.opOutcome(first.id)).toBe('rejected')
    expect(await session.topicLastOpId('slot')).toBe(earlier.id)
    expect(current.executionState[privateLog ? 'default' : 'public']).not.toBe(`cas:sha256-${executionHash}`)

    await session.collectGarbage()
    expect(await captured.opOutcome?.(first.id)).toBe('accepted')
    expect(await captured.opOutcome?.(earlier.id)).toBeNull()
    expect(await captured.topicLastOpId?.('slot')).toBe(first.id)
    expect(await captured.query('slot')).toEqual([['first']])
    expect(await session.cas.get(executionHash)).not.toBeNull()
    expect(await session.cas.get(sqlRoot)).not.toBeNull()

    // Releasing one holder twice must leave the other holder's exact roots pinned.
    captured.release()
    captured.release()
    await session.collectGarbage()
    expect(await secondHolder.opOutcome?.(first.id)).toBe('accepted')
    expect(await secondHolder.topicLastOpId?.('slot')).toBe(first.id)
    expect(await secondHolder.query('slot')).toEqual([['first']])

    secondHolder.release()
    await session.collectGarbage()
    expect(sqlBranch.query('SELECT value FROM slot').rows).toEqual([['first']])
    sqlBranch.close()
    await session.collectGarbage()
    expect(await session.cas.get(executionHash)).toBeNull()
    expect(await session.cas.get(sqlRoot)).toBeNull()
    expect(await session.opOutcome(first.id)).toBe('rejected')
    expect((await session.query('slot')).value).toEqual([['earlier']])
  } finally {
    captured.release()
    secondHolder.release()
    sqlBranch.close()
  }
})
