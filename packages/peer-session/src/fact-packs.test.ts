/**
 * Fact packs (fact-packs.ts): the envelopes of folded settled ops move into journal packs, the
 * per-envelope store keys go, and a warm open lists none of them. Randomized differential: a
 * packing replica (warm reopens, late earlier ops, rewinds into packed history) always equals a
 * fresh replica that replays every op; packed envelopes are served to a fresh peer; old stores
 * migrate once.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, type CborValue } from '@chronolog/canonical'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { PackedFacts, type PackedEnvelopeMetadata } from './fact-packs.js'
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
const FOLD = { high: 16, keep: 4, checkpoint: 8, pack: 8 }

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

function listing(store: MemoryBytesStore): { store: BytesStore; listed: string[] } {
  const listed: string[] = []
  const wrapped: BytesStore = {
    get: k => store.get(k), getMany: ks => Promise.all(ks.map(k => store.get(k))), put: (k, v) => store.put(k, v), putMany: e => store.putMany(e),
    compareAndSwap: (key, expected, next, options) => store.compareAndSwap(key, expected, next, options),
    conditionalBatch: (condition, changes, options) => store.conditionalBatch(condition, changes, options),
    delete: k => store.delete(k), deleteMany: ks => store.deleteMany(ks),
    keys: async prefix => { const keys = await store.keys(prefix); listed.push(...keys); return keys },
    latestChangeSeq: () => store.latestChangeSeq(), readChangesSince: seq => store.readChangesSince(seq),
  }
  return { store: wrapped, listed }
}

async function setup() {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog: true,
    imports: { 'app/counter': COUNTER },
    topics: { counter: { module: 'app/counter', initialState: null } },
  })
  const epochKeys = new Map([[0, created.epoch0Key!]])
  const open = async (store: BytesStore, who: typeof a, fold?: typeof FOLD | { readonly high: number; readonly keep: number; readonly pack: number }): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys, ...(fold === undefined ? {} : { fold }),
    })
    closes.push(() => session.close())
    return session
  }
  const write = async (s: ApplicationSession, v: number, ts: number, operationId?: string) => {
    const op = await s.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v } }], authorTimestampMs: BigInt(ts), ...(operationId === undefined ? {} : { operationId }) })
    expect((await op.materialized()).outcome).toBe('accepted')
    return op
  }
  /** B retains every op of A it holds, and A hears of it (A's own ops settle). */
  const settle = async (sa: ApplicationSession, sb: ApplicationSession) => {
    await sb.mergeFacts(await sa.exportFacts())
    const held = sb.unreceiptedOpIdsByAuthor(a.identity.publicKey, true)
    if (held.length === 0) return
    const retentions = await sb.retainMany(held.map(opId => ({ opId })))
    await sa.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions, evidence: [] })
  }
  return { a, b, open, write, settle }
}

const envKeys = async (store: MemoryBytesStore): Promise<number> => (await store.keys()).filter(k => k.includes('/enc-env/')).length

describe('packed identity table', () => {
  const hash = (byte: number): string => bytesToHex(new Uint8Array(32).fill(byte))
  const author = (last: number): Uint8Array => {
    const bytes = new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES).fill(7)
    bytes[bytes.length - 1] = last
    return bytes
  }
  const metadata = (id: number, signer: Uint8Array): PackedEnvelopeMetadata => ({
    opId: hash(id), digest: hash(id + 10), logId: new Uint8Array(32).fill(5),
    authorTimestampMs: BigInt(id), author: signer, group: 'default', epoch: 0, operationId: 'save',
  })

  it('round-trips full signer keys and separates authors sharing the first 32 bytes', () => {
    const a = author(1), b = author(2), first = metadata(1, a), second = metadata(2, b)
    const packed = PackedFacts.empty().with([hash(20)], [[first]])
    const added = PackedFacts.decode(packed.encode()).with([hash(21)], [[second]])
    const restored = PackedFacts.decode(added.encode())
    expect(restored.metadataAt(0)).toEqual(first)
    expect(restored.metadataAt(1)).toEqual(second)
    expect(restored.ownOpId(hash(5), bytesToHex(a), 'encrypted/default', 'save')).toBe(first.opId)
    expect(restored.ownOpId(hash(5), bytesToHex(b), 'encrypted/default', 'save')).toBe(second.opId)
    expect(restored.ownOpId(hash(5), bytesToHex(author(3)), 'encrypted/default', 'save')).toBeUndefined()
    expect(restored.ownOpId(hash(5), bytesToHex(a.subarray(0, 32)), 'encrypted/default', 'save')).toBeUndefined()
    expect(restored.logIdAt(0)).toHaveLength(32)
  })

  it('rejects duplicate envelope metadata with a different signer beyond byte 32', () => {
    const original = metadata(1, author(1)), forged = { ...original, author: author(2) }
    const a = PackedFacts.empty().with([hash(20)], [[original]])
    const b = PackedFacts.empty().with([hash(21)], [[forged]])
    expect(() => a.with([hash(21)], [[forged]])).toThrow('FACT_PACK_METADATA_MISMATCH')
    expect(() => a.merge(b)).toThrow('FACT_PACK_METADATA_MISMATCH')
  })

  it('rejects malformed author tables while preserving the 32-byte target and digest fields', () => {
    for (const length of [32, MLDSA65_PUBLIC_KEY_BYTES - 1, MLDSA65_PUBLIC_KEY_BYTES + 1]) {
      expect(() => PackedFacts.empty().with([hash(20)], [[metadata(1, new Uint8Array(length))]])).toThrow('FACT_PACKS_INVALID')
    }
    const packed = PackedFacts.empty().with([hash(20)], [[metadata(1, author(1))]])
    const value = decodeCanonicalCbor(packed.encode(), DEFAULT_DECODE_LIMITS) as CborValue[]
    value[3] = new Uint8Array(32)
    expect(() => PackedFacts.decode(encodeCanonicalCbor(value))).toThrow('FACT_PACKS_INVALID')
    value[3] = author(1)
    const records = (value[5] as Uint8Array).slice()
    new DataView(records.buffer).setUint16(72, 1, false)
    value[5] = records
    expect(() => PackedFacts.decode(encodeCanonicalCbor(value))).toThrow('FACT_PACKS_INVALID')
  })
})

describe('fact packs', () => {
  for (const seed0 of [7, 23, 101]) it(`a packing replica equals a full replay under random writes, late ops and warm reopens (seed ${seed0})`, async () => {
    const { a, b, open, write, settle } = await setup()
    const storeA = new MemoryBytesStore()
    let sa = await open(storeA, a, FOLD)
    const sb = await open(new MemoryBytesStore(), b)
    let seed = seed0
    const rnd = (n: number): number => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n }
    const first = await write(sa, 0, 1_000, 'a-first')
    let ts = 1_010
    for (let round = 0; round < 6; round++) {
      for (let i = 0; i < 20; i++) { ts += 10; await write(sa, round * 100 + i, ts) }
      if (rnd(2) === 0) {
        // A late op from B that sorts inside (possibly packed) folded history.
        await write(sb, 9_000 + round, 1_005 + rnd(ts - 1_005))
        await sa.mergeFacts(await sb.exportFacts())
      }
      await settle(sa, sb)
      ts += 10; await write(sa, -round, ts) // a pass after the receipts: the settled prefix folds
      await sa.flushMaterializedCache()
      if (rnd(3) !== 0) { await sa.close(); sa = await open(storeA, a, FOLD) }
      const reference = await open(new MemoryBytesStore(), b)
      await reference.mergeFacts(await sb.exportFacts())
      await reference.mergeFacts(await sa.exportFacts())
      expect(sa.revision().digest).toBe(reference.revision().digest)
      expect((await sa.query('counter')).value).toEqual((await reference.query('counter')).value)
      await reference.close()
    }
    await sa.flushMaterializedCache()
    await sa.close()
    // Packed history is neither listed nor held per envelope; reads of packed ops are unchanged.
    expect(await envKeys(storeA)).toBeLessThan(40)
    const { store, listed } = listing(storeA)
    sa = await open(store, a, FOLD)
    expect(listed.filter(k => k.includes('/enc-env/')).length).toBeLessThan(40)
    expect(await sa.inspectOperation('a-first')).toMatchObject({ opId: first.id, operationId: 'a-first', stored: true, author: a.identity.publicKey, authorTimestampMs: '1000', visibility: 'encrypted' })
    expect((await sa.operations.get('a-first'))?.id).toBe(first.id)
    expect((await sa.operations.retry('a-first')).id).toBe(first.id)
    expect((await sa.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v: 0 } }], operationId: 'a-first' })).id).toBe(first.id)
    // A fresh peer gets every envelope, packed ones included, and converges.
    const fresh = await open(new MemoryBytesStore(), b)
    await fresh.mergeFacts(await sa.exportFacts())
    expect(fresh.revision().digest).toBe(sa.revision().digest)
    const exported = await sa.exportFactsById('private', sa.factIds('private').ids())
    expect(exported.encryptedEnvelopes.length).toBe(sa.factIds('private').size)
  }, 90_000)

  it('the listing does not grow with history, and an old store migrates once', async () => {
    const { a, b, open, write, settle } = await setup()
    const listedAt = async (n: number): Promise<number> => {
      const storeA = new MemoryBytesStore()
      // Written without packs (an old store), then opened with them: the open migrates.
      const old = await open(storeA, a, { high: 16, keep: 4, pack: 1_000_000 })
      const sb = await open(new MemoryBytesStore(), b)
      for (let i = 0; i < n; i++) await write(old, i, 1_000 + i)
      await settle(old, sb)
      await old.close()
      expect(await envKeys(storeA)).toBe(n)
      const migrating = await open(storeA, a, FOLD)
      const digest = migrating.revision().digest
      await migrating.close()
      const { store, listed } = listing(storeA)
      const s = await open(store, a, FOLD)
      expect(s.revision().digest).toBe(digest)
      expect((await s.query('counter')).value).toMatchObject({ n })
      await s.close()
      await sb.close()
      return listed.length
    }
    const small = await listedAt(40)
    const large = await listedAt(160)
    expect(large - small).toBeLessThan(FOLD.high + FOLD.pack)
  }, 90_000)
})
