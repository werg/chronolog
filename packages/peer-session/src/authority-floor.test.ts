/** Fresh authoring follows known authority; later materialization never rewrites an existing intent. */
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeOperationCore, decodeSignedOperation } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const NOTES = `export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) return { ok: false, code: 'writer_required' };
    if (typeof tx.payload === 'string' && tx.payload.startsWith('reject:')) return { ok: false, code: tx.payload.slice(7) };
    return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};`

const SKEW_MS = 62_000n
const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function pair() {
  const stores = [new MemoryBytesStore(), new MemoryBytesStore()]
  const [devA, devB] = await Promise.all(stores.map(store => openApplicationDevice({ store, create: true })))
  closes.push(async () => { await devA!.close() }, async () => { await devB!.close() })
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
  const admit = (authorTimestampMs = BigInt(Date.now()) + SKEW_MS) => a.admitMember({
    publicKey: devB!.identity.publicKey, wrapKey: devB!.wrapKey.publicKey, writer: true, authorTimestampMs,
  })
  const deliver = async (from: ApplicationSession, to: ApplicationSession) => to.mergeFacts(await from.exportFacts())
  const reopenB = async () => {
    await b.close()
    const device = await openApplicationDevice({ store: stores[1]! })
    closes.push(async () => { await device.close() })
    return open(device)
  }
  return { a, b, admit, deliver, reopenB }
}
const note = (session: ApplicationSession, text: string, operationId?: string) =>
  session.submit({ updates: [{ topic: 'notes', input: text }], ...(operationId === undefined ? {} : { operationId }) })
async function authoredFacts(session: ApplicationSession, author = session.identity.publicKey) {
  return (await session.exportFacts()).publicOps.flatMap(bytes => {
    const core = decodeOperationCore(decodeSignedOperation(bytes).coreBytes)
    return bytesToHex(core.author) === author ? [{ operationId: core.operationId, bytes: bytesToHex(bytes) }] : []
  }).sort((a, b) => a.operationId.localeCompare(b.operationId))
}

describe('authoring after authority', () => {
  it('stamps fresh writes after an admission a skewed admitter dated in the future', async () => {
    const { a, b, admit, deliver } = await pair()
    const admission = await admit()
    await deliver(a, b)
    const admittedAt = BigInt((await admission.inspect()).authorTimestampMs!)
    expect(admittedAt).toBeGreaterThan(BigInt(Date.now()) + SKEW_MS - 5_000n)
    const first = await note(b, 'right after admission'), second = await note(b, 'and another')
    for (const op of [first, second]) {
      expect(BigInt((await op.inspect()).authorTimestampMs!)).toBeGreaterThan(admittedAt)
      expect((await op.materialized()).outcome).toBe('accepted')
    }
    await deliver(b, a)
    await expect.poll(async () => (await a.query('notes')).value).toEqual(['right after admission', 'and another'])
  })

  it('preserves offline originals through late admission, replay and restart; a reviewed new intent is explicit', async () => {
    const { a, b, admit, deliver, reopenB } = await pair()
    const early = await note(b, 'written offline', 'offline-1')
    expect((await early.materialized()).outcome).toBe('rejected')
    const original = await early.inspect(), facts = await authoredFacts(b)
    const admission = await admit()
    await deliver(a, b)
    await b.flushMaterializedCache()
    expect((await b.query('notes')).value).toEqual([])
    expect(await authoredFacts(b)).toEqual(facts)
    expect('reauthorRejected' in b).toBe(false)
    expect(await b.operations.get('offline-1~a1')).toBeNull()
    await deliver(a, b)
    await b.flushMaterializedCache()
    const reopened = await reopenB()
    expect((await reopened.query('notes')).value).toEqual([])
    expect(await authoredFacts(reopened)).toEqual(facts)
    const stillOriginal = (await reopened.operations.get('offline-1'))!
    expect(await stillOriginal.inspect()).toMatchObject({ opId: original.opId, operationId: original.operationId,
      authorTimestampMs: original.authorTimestampMs, materialized: { outcome: 'rejected' } })
    // Reusing a known request identity remains idempotent; it is never a request to rewrite time.
    const duplicate = await note(reopened, 'written offline', 'offline-1')
    expect(duplicate.id).toBe(early.id)
    expect(await authoredFacts(reopened)).toEqual(facts)
    const explicit = await note(reopened, 'reviewed and explicitly submitted', 'reviewed-1')
    expect(explicit.id).not.toBe(early.id)
    expect((await explicit.materialized()).outcome).toBe('accepted')
    expect(BigInt((await explicit.inspect()).authorTimestampMs!)).toBeGreaterThan(BigInt((await admission.inspect()).authorTimestampMs!))
    expect((await stillOriginal.inspect()).materialized?.outcome).toBe('rejected')
    const after = await authoredFacts(reopened)
    expect(after.map(fact => fact.operationId)).toEqual(['offline-1', 'reviewed-1'])
    expect(after[0]).toEqual(facts[0])
    await deliver(reopened, a)
    await expect.poll(async () => (await a.query('notes')).value).toEqual(['reviewed and explicitly submitted'])
    expect(await authoredFacts(a, reopened.identity.publicKey)).toEqual(after)
  })

  it('never retries business rejections when a later authority update names the same writer', async () => {
    const { a, b, admit, deliver, reopenB } = await pair()
    await admit()
    await deliver(a, b)
    const rejected = await Promise.all([
      note(b, 'reject:business_rule', 'business-1'), note(b, 'reject:invalid_value', 'validation-1'),
    ])
    for (const op of rejected) expect((await op.materialized()).outcome).toBe('rejected')
    const facts = await authoredFacts(b)
    const newest = (await Promise.all(rejected.map(op => op.inspect()))).reduce((max, op) => {
      const at = BigInt(op.authorTimestampMs!); return at > max ? at : max
    }, 0n)
    await admit(newest + 1_000n)
    await deliver(a, b)
    await b.flushMaterializedCache()
    expect((await b.query('notes')).value).toEqual([])
    expect(await authoredFacts(b)).toEqual(facts)
    const reopened = await reopenB()
    await reopened.flushMaterializedCache()
    expect(await authoredFacts(reopened)).toEqual(facts)
    for (const op of rejected) {
      expect((await (await reopened.operations.get(op.operationId))!.materialized()).outcome).toBe('rejected')
      expect(await reopened.operations.get(`${op.operationId}~a1`)).toBeNull()
    }
  })
})
