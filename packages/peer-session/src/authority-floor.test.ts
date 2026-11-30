/**
 * A device never authors an op that sorts before the authority it relies on: an admission stamped
 * in the future by an admitter whose clock runs ahead still precedes this device's next writes,
 * and writes authored offline before the admission reached the device are re-authored once after
 * it (same updates, operation id `<id>~a1`), so they are never silently lost.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const NOTES = `export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) return { ok: false, code: 'writer_required' };
    return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};`

const SKEW_MS = 62_000n

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function pair() {
  const [devA, devB] = await Promise.all([1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  const created = await createLogGenesis({
    creator: { publicKey: devA!.identity.publicKey, wrapKey: devA!.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: false,
    imports: { 'app/notes': NOTES },
    topics: { notes: { module: 'app/notes', initialState: [] } },
  })
  const open = async (device: typeof devA): Promise<ApplicationSession> => {
    const session = await createApplicationSession({ device: device!, genesis: created.genesisBytes, casNodes: created.casNodes })
    closes.push(() => session.close())
    return session
  }
  const a = await open(devA), b = await open(devB)
  /** A, its clock 62 s ahead, admits B as a writer. */
  const admit = () => a.admitMember({ publicKey: devB!.identity.publicKey, wrapKey: devB!.wrapKey.publicKey, writer: true, authorTimestampMs: BigInt(Date.now()) + SKEW_MS })
  const deliver = async (from: ApplicationSession, to: ApplicationSession) => to.mergeFacts(await from.exportFacts())
  return { a, b, admit, deliver }
}

const note = (session: ApplicationSession, text: string, operationId?: string) =>
  session.submit({ updates: [{ topic: 'notes', input: text }], ...(operationId === undefined ? {} : { operationId }) })

describe('authoring after authority', () => {
  it('stamps writes after an admission a skewed admitter dated in the future', async () => {
    const { a, b, admit, deliver } = await pair()
    const admission = await admit()
    await deliver(a, b)
    const admittedAt = BigInt((await admission.inspect()).authorTimestampMs!)
    expect(admittedAt).toBeGreaterThan(BigInt(Date.now()) + SKEW_MS - 5_000n)
    // Immediately after the admission arrives, while the local clock is still 62 s behind it.
    const first = await note(b, 'right after admission')
    const second = await note(b, 'and another')
    for (const op of [first, second]) {
      const info = await op.inspect()
      expect(BigInt(info.authorTimestampMs!)).toBeGreaterThan(admittedAt)
      expect((await op.materialized()).outcome).toBe('accepted')
    }
    await deliver(b, a)
    await expect.poll(async () => (await a.query('notes')).value).toEqual(['right after admission', 'and another'])
  })

  it('re-authors writes made offline before the admission arrived, once', async () => {
    const { a, b, admit, deliver } = await pair()
    // B writes before it is a member (offline, before any admission reached it).
    const early = await note(b, 'written offline', 'offline-1')
    expect((await early.materialized()).outcome).toBe('rejected')
    await admit()
    await deliver(a, b)
    // The original sorts before B's admission and stays rejected; its re-authored copy lands after.
    await expect.poll(async () => (await b.operations.get('offline-1~a1')) !== null).toBe(true)
    const again = (await b.operations.get('offline-1~a1'))!
    expect((await again.materialized()).outcome).toBe('accepted')
    expect((await early.inspect()).materialized?.outcome).toBe('rejected')
    expect((await b.query('notes')).value).toEqual(['written offline'])
    // Idempotent: asking again re-authors nothing new.
    expect(await b.reauthorRejected()).toEqual([])
    await deliver(b, a)
    await expect.poll(async () => (await a.query('notes')).value).toEqual(['written offline'])
  })

  it('leaves rejections that no authority op explains alone', async () => {
    const { a, b, admit, deliver } = await pair()
    await admit()
    await deliver(a, b)
    // A write B makes after its admission that the app rejects for another reason is not repeated.
    const bad = await b.submit({ updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'verify' } }], visibility: 'public' })
    expect((await bad.materialized()).outcome).toBe('rejected')
    // A later admission of someone else advances the authority frontier but names no op of B.
    const other = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    await a.admitMember({ publicKey: other.identity.publicKey, wrapKey: other.wrapKey.publicKey })
    await deliver(a, b)
    expect(await b.reauthorRejected()).toEqual([])
    expect(await b.operations.get(`${(await bad.inspect()).operationId}~a1`)).toBeNull()
  })
})
